"""Stage 4: bounded report writing, deterministic evidence checks, Markdown output."""

from collections import Counter
from time import perf_counter

from ..config import SCOPE_CWES
from ..contracts import Report, VerificationArtifact
from ..harness import finish, new_record
from ..reporting_agent import run_reporting_agent
from ..reporting_tool import create_decision_tool
from . import RunContext


def check_report(report: Report, verifications: list[VerificationArtifact]):
    """Problems that make the model's report unusable. Empty list means it passed."""
    supported = {d.candidate_id: d for v in verifications for d in v.decisions if d.outcome == "supported"}
    problems = []
    used = Counter()
    finding_ids = Counter(finding.id for finding in report.findings)
    if any(count > 1 for count in finding_ids.values()):
        problems.append("Finding IDs must be unique")
    for finding in report.findings:
        used.update(finding.decision_ids)
        if finding.cwe not in SCOPE_CWES:
            problems.append(f"{finding.id}: {finding.cwe} is outside the scope {list(SCOPE_CWES)}")
        # Stage 3 sets each decision's CWE from its rule; a finding must keep it, not relabel it.
        mismatched = [cid for cid in finding.decision_ids if cid in supported
                      and supported[cid].cwe is not None and supported[cid].cwe != finding.cwe]
        if mismatched:
            problems.append(f"{finding.id}: CWE {finding.cwe} differs from its decisions' CWE {mismatched}")
        unknown = [cid for cid in finding.decision_ids if cid not in supported]
        if unknown:
            problems.append(f"{finding.id}: not based on supported decisions {unknown}")
        allowed = {(r.file, r.start_line, r.end_line) for cid in finding.decision_ids if cid in supported
                   for r in supported[cid].evidence}
        new = [r.model_dump() for r in finding.evidence if (r.file, r.start_line, r.end_line) not in allowed]
        if new:
            problems.append(f"{finding.id}: evidence not taken from its decisions {new}")
        cited = {(ref.file, ref.start_line, ref.end_line) for ref in finding.evidence}
        for candidate in finding.decision_ids:
            if candidate in supported and not cited.intersection(
                (ref.file, ref.start_line, ref.end_line) for ref in supported[candidate].evidence
            ):
                problems.append(f"{finding.id}: no evidence from decision {candidate}")
    missing = sorted(set(supported) - used.keys())
    if missing:
        problems.append(f"Supported decisions omitted: {missing}")
    repeated = sorted(candidate for candidate, count in used.items() if count > 1)
    if repeated:
        problems.append(f"Decisions reported more than once: {repeated}")
    return problems


def run(ctx: RunContext, verifications: list[VerificationArtifact], entry_points: list[dict]):
    decisions = [d.model_dump(mode="json") for v in verifications for d in v.decisions]
    payload = {
        "entry_points": entry_points,
        "decision_catalog": [{"candidate_id": d["candidate_id"], "outcome": d["outcome"]} for d in decisions],
        "related_observations": [o.model_dump(mode="json") for v in verifications for o in v.related_observations],
    }
    accessed = set()
    try:
        tool = create_decision_tool(verifications, accessed)
    except ValueError as exc:
        return None, finish(new_record("reporting"), perf_counter(), error="invalid_decisions", details=str(exc))
    report, record = run_reporting_agent(ctx.model, payload, tool)
    problems = check_report(report, verifications) if report is not None else []
    unread = sorted({d["candidate_id"] for d in decisions} - accessed)
    if report is not None and unread:
        problems.append(f"Verification decisions not retrieved through the tool: {unread}")
    if problems:
        record.update(status="failed", error="unsupported_finding", details=problems, artifact=None)
        report = None
    return report, record


def render_markdown(report: Report | None, verifications: list[VerificationArtifact]) -> str:
    """Render supported findings and preserve the complete verification ledger."""
    def cell(value):
        return str(value).replace("|", "\\|").replace("\n", " ")

    def evidence(refs):
        return "<br>".join(f"{cell(r.file)}:{r.start_line}-{r.end_line}" for r in refs) or "-"

    decisions = [d for verification in verifications for d in verification.decisions]
    counts = Counter(d.outcome for d in decisions)
    lines = [
        "# VTM file-upload security assessment", "",
        "## Executive summary", "",
        f"Verification decisions: {counts['supported']} supported, {counts['rejected']} rejected, "
        f"{counts['unresolved']} unresolved.",
        "Static source review only. No runtime exploit or successful attack is established by this report.", "",
    ]
    if report is not None:
        lines += [report.summary, "", "## Supported findings", "",
                  "| ID | Finding | CWE | Severity | Endpoint | Evidence |", "|---|---|---|---|---|---|"]
        for f in report.findings:
            lines.append("| " + " | ".join([
                cell(f.id), cell(f.title), cell(f.cwe), cell(f.severity), cell(f.endpoint), evidence(f.evidence),
            ]) + " |")
        for f in report.findings:
            lines += ["", f"### {f.id}: {f.title}",
                      f"- **Assessment:** statically supported; {f.cwe}; severity: {f.severity}.",
                      f"- **Endpoint:** {f.endpoint}",
                      f"- **Verification IDs:** {', '.join(f.decision_ids)}",
                      f"- **Prerequisites:** {f.prerequisites}",
                      f"- **Potential impact:** {f.impact}",
                      f"- **Remediation:** {f.remediation}",
                      f"- **Evidence:** {evidence(f.evidence)}"]
        if not report.findings:
            lines.append("\nNo supported findings were reported. This is not a declaration that VTM is safe.")
    else:
        lines += ["**FALLBACK: the reporting agent did not produce an accepted report.**",
                  "The verification decisions below are preserved; report completion is not claimed."]
    lines += ["", "## Verification decision ledger", "",
              "| Candidate | Outcome | Evidence | Explanation | Unresolved assumptions |",
              "|---|---|---|---|---|"]
    for d in decisions:
        lines.append("| " + " | ".join([
            cell(d.candidate_id), cell(d.outcome), evidence(d.evidence), cell(d.explanation),
            cell("; ".join(d.unresolved_assumptions)) or "-",
        ]) + " |")
    observations = [item for v in verifications for item in v.related_observations]
    if observations:
        lines += ["", "## Related observations (outside supported CWE-434 findings)", ""]
        lines += [f"- {item.cwe}: {item.description} Evidence: {evidence(item.evidence)}" for item in observations]
    lines += ["", "## Limitations and next steps",
              "- Coverage depends on discovery, scan scope, and verification completion; unreviewed paths remain unknown.",
              "- File storage or upload alone does not establish executable file serving or remote code execution.",
              "- Independently review deployment controls and add appropriate regression tests before claiming a fix."]
    if report is not None:
        lines += [f"- {item}" for item in report.limitations]
    lines += ["", "## Provenance",
              "Use decisions.json for the verification artifacts, report.json for accepted report data, "
              "and record.json for reporting prompts/skill hashes, model settings, tool activity and failures."]
    return "\n".join(lines) + "\n"
