"""Stage 4 · Reporting (model, no tools). Owner: TBD.

Turns supported decisions into the course security-assessment format. Python checks that every
finding maps to supported decisions and only reuses their evidence; if the model stage fails,
a plain report is rendered from the decisions so the run still has a report.

TODO (owner):
  * Tune prompts/reporting.md and the severity guidance.
  * Extend render_markdown() to the full course template (TEMPLATES.md#security-assessment).
"""

from ..config import STAGES
from ..contracts import Report, VerificationArtifact
from ..harness import skill_path, run_model_stage
from . import RunContext


def check_report(report: Report, verifications: list[VerificationArtifact]):
    """Problems that make the model's report unusable. Empty list means it passed."""
    supported = {d.candidate_id: d for v in verifications for d in v.decisions if d.outcome == "supported"}
    problems = []
    for finding in report.findings:
        unknown = [cid for cid in finding.decision_ids if cid not in supported]
        if unknown:
            problems.append(f"{finding.id}: not based on supported decisions {unknown}")
        allowed = {(r.file, r.start_line, r.end_line) for cid in finding.decision_ids if cid in supported
                   for r in supported[cid].evidence}
        new = [r.model_dump() for r in finding.evidence if (r.file, r.start_line, r.end_line) not in allowed]
        if new:
            problems.append(f"{finding.id}: evidence not taken from its decisions {new}")
    return problems


def run(ctx: RunContext, verifications: list[VerificationArtifact], entry_points: list[dict]):
    decisions = [d.model_dump(mode="json") for v in verifications for d in v.decisions]
    payload = {
        "entry_points": entry_points,
        "decisions": [d for d in decisions if d["outcome"] in ("supported", "unresolved")],
        "related_observations": [o.model_dump(mode="json") for v in verifications for o in v.related_observations],
    }
    skill_text = (skill_path("security-report") / "SKILL.md").read_text(encoding="utf-8")
    report, record = run_model_stage("reporting", STAGES["reporting"], Report,
                                     model=ctx.model, payload=payload, skill_text=skill_text)
    if report is not None and (problems := check_report(report, verifications)):
        record.update(status="failed", error="unsupported_finding", details=problems)
        report = None
    return report, record


def render_markdown(report: Report | None, verifications: list[VerificationArtifact]) -> str:
    """Markdown report. Falls back to a decision table when the model report is missing."""
    lines = ["# Unrestricted file upload assessment", ""]
    if report is not None:
        lines += [report.summary, "", "| ID | Finding | CWE | Severity | Endpoint | Evidence |", "|---|---|---|---|---|---|"]
        for f in report.findings:
            evidence = "<br>".join(f"{r.file}:{r.start_line}-{r.end_line}" for r in f.evidence)
            lines.append(f"| {f.id} | {f.title} | {f.cwe} | {f.severity} | `{f.endpoint}` | {evidence} |")
        lines += ["", "## Limitations", *[f"- {item}" for item in report.limitations]]
    else:
        lines += ["_The reporting stage did not produce a valid report. Decisions as recorded:_", "",
                  "| Candidate | Outcome | Evidence | Explanation |", "|---|---|---|---|"]
        for v in verifications:
            for d in v.decisions:
                evidence = "<br>".join(f"{r.file}:{r.start_line}-{r.end_line}" for r in d.evidence) or "-"
                lines.append(f"| {d.candidate_id} | {d.outcome} | {evidence} | {d.explanation} |")
    return "\n".join(lines) + "\n"
