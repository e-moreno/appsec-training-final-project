"""Stage 3 · Verification (DeepAgents, one bounded task per entry point). Owner: e-moreno.

Validates stage 2's Semgrep candidates against the source and passes only the true positives on.

For each group of candidates (one entry point, or the candidates with none), a bounded DeepAgents
task re-reads the code with read-only file tools and the scan_uploads tool and decides every
candidate: supported, rejected or unresolved. Python then validates the task's output:

  * exactly one decision per candidate in the task (else the task fails: missing_or_duplicate_decisions);
  * every citation is a line this task read (the harness: unsupported_reference);
  * each decision gets the CWE of its candidate's rule, from the rule metadata, not from the model;
  * a supported decision must cite the candidate's own location; if it does not, it becomes
    unresolved and the record says why (downgraded).

One failing task does not stop the others. Groups beyond MAX_VERIFICATION_TASKS are recorded as
skipped. true_positives() keeps only the supported decisions: that is all stage 4 receives.
decisions.json and the scores keep every decision.
"""

from collections import defaultdict
from functools import cache

from ..config import MAX_VERIFICATION_TASKS, STAGES
from ..contracts import ScanCandidates, UploadInventory, VerificationArtifact
from ..harness import StageFailure, finish, new_record, run_agent_stage
from ..scoring import rule_cwes
from ..tools import make_scan_tool
from . import RunContext


@cache
def cwe_by_rule() -> dict[str, str]:
    return rule_cwes()


def group_candidates(inventory: UploadInventory, scan: ScanCandidates):
    """One task per entry point. Candidates without an entry point form their own group."""
    entry_points = {item.id: item for item in inventory.entry_points}
    groups = defaultdict(list)
    for candidate in scan.candidates:
        groups[candidate.entry_point_id].append(candidate)
    return [(entry_points.get(key), items) for key, items in groups.items()]


def cites_location(decision, candidate) -> bool:
    """True if any evidence range in the candidate's file overlaps the candidate's lines."""
    loc = candidate.location
    return any(ref.file == loc.file and ref.start_line <= loc.end_line and ref.end_line >= loc.start_line
               for ref in decision.evidence)


def validate(artifact: VerificationArtifact, candidates, record) -> VerificationArtifact:
    """Attach each decision's CWE and downgrade supported decisions that do not cite the candidate."""
    by_id = {candidate.id: candidate for candidate in candidates}
    decisions, downgraded = [], []
    for decision in artifact.decisions:
        candidate = by_id[decision.candidate_id]
        update = {"cwe": cwe_by_rule().get(candidate.rule_id)}
        if decision.outcome == "supported" and not cites_location(decision, candidate):
            loc = candidate.location
            where = f"{loc.file}:{loc.start_line}"
            update.update(outcome="unresolved", unresolved_assumptions=[
                f"Marked supported without citing the candidate location {where}; not confirmed."])
            downgraded.append(decision.candidate_id)
        decisions.append(decision.model_copy(update=update))
    if downgraded:
        record["downgraded"] = downgraded
    # Re-validate so the Decision rules (e.g. unresolved needs assumptions) still hold.
    return VerificationArtifact.model_validate({**artifact.model_dump(mode="json"),
                                                "decisions": [d.model_dump(mode="json") for d in decisions]})


def run_task(ctx: RunContext, entry_point, candidates, *, extra_tools=()):
    cwes = cwe_by_rule()
    payload = {
        "assignment": "Validate each candidate against the source. Decide supported, rejected or unresolved "
                      "for the candidate's CWE, citing only lines you read in this task.",
        "entry_point": entry_point.model_dump(mode="json") if entry_point else None,
        "candidates": [{**item.model_dump(mode="json"), "cwe": cwes.get(item.rule_id)} for item in candidates],
    }
    artifact, record = run_agent_stage(
        "verification", STAGES["verification"], VerificationArtifact,
        model=ctx.model, repo_dir=ctx.repo_dir, payload=payload, extra_tools=extra_tools,
    )
    record["entry_point_id"] = entry_point.id if entry_point else None
    record["candidate_ids"] = [item.id for item in candidates]
    if artifact is not None:
        decided = [item.candidate_id for item in artifact.decisions]
        expected = record["candidate_ids"]
        if sorted(decided) != sorted(expected):
            record.update(status="failed", error="missing_or_duplicate_decisions",
                          details={"expected": expected, "decided": decided})
            artifact = None
        else:
            artifact = validate(artifact, candidates, record)
            record["artifact"] = artifact.model_dump(mode="json")
    return artifact, record


def skipped_record(entry_point, candidates):
    record = new_record("verification")
    record.update(status="skipped", error="task_limit", seconds=0,
                  entry_point_id=entry_point.id if entry_point else None,
                  candidate_ids=[item.id for item in candidates],
                  details=f"More than {MAX_VERIFICATION_TASKS} groups; these candidates were not verified.")
    return record


def run(ctx: RunContext, inventory: UploadInventory, scan: ScanCandidates):
    """Returns (list of VerificationArtifact, list of task records). Includes every decision."""
    artifacts, records = [], []
    scan_tool = make_scan_tool(ctx.repo_dir)
    groups = group_candidates(inventory, scan)
    for entry_point, candidates in groups[:MAX_VERIFICATION_TASKS]:
        artifact, record = run_task(ctx, entry_point, candidates, extra_tools=[scan_tool])
        records.append(record)
        if artifact is not None:
            artifacts.append(artifact)
    records += [skipped_record(entry_point, candidates) for entry_point, candidates in groups[MAX_VERIFICATION_TASKS:]]
    return artifacts, records


def true_positives(verifications: list[VerificationArtifact]) -> list[VerificationArtifact]:
    """Only the supported decisions, which is all stage 4 receives. Related observations are kept."""
    return [v.model_copy(update={"decisions": [d for d in v.decisions if d.outcome == "supported"]})
            for v in verifications]


__all__ = ["run", "run_task", "group_candidates", "true_positives", "validate", "StageFailure", "finish",
           "new_record"]
