"""Stage 3 · Verification (DeepAgents, one bounded task per entry point). Owner: TBD.

Re-reads the code independently and decides each candidate: supported, rejected or unresolved.
Output per task: contracts.VerificationArtifact. One failing task does not stop the others.

TODO (owner):
  * Write skills/file-upload-review/SKILL.md from the draft checklist.
  * Tune prompts/verification.md; decide whether to pass Semgrep locations (design §9.3, change 2).
  * Give the agent workflow.tools.scan_uploads once stage 2 implements it.
"""

from collections import defaultdict

from ..config import MAX_VERIFICATION_TASKS, STAGES
from ..contracts import ScanCandidates, UploadInventory, VerificationArtifact
from ..harness import StageFailure, finish, new_record, run_agent_stage
from ..tools import make_scan_tool
from . import RunContext


def group_candidates(inventory: UploadInventory, scan: ScanCandidates):
    """One task per entry point. Candidates without an entry point form their own group."""
    entry_points = {item.id: item for item in inventory.entry_points}
    groups = defaultdict(list)
    for candidate in scan.candidates:
        groups[candidate.entry_point_id].append(candidate)
    return [(entry_points.get(key), items) for key, items in groups.items()]


def run_task(ctx: RunContext, entry_point, candidates, *, extra_tools=()):
    payload = {
        "assignment": "Verify each candidate independently against the source. Decide supported, rejected or "
                      "unresolved, citing only lines you read in this task.",
        "entry_point": entry_point.model_dump(mode="json") if entry_point else None,
        "candidates": [item.model_dump(mode="json") for item in candidates],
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
    return artifact, record


def run(ctx: RunContext, inventory: UploadInventory, scan: ScanCandidates):
    """Returns (list of VerificationArtifact, list of task records)."""
    artifacts, records = [], []
    scan_tool = make_scan_tool(ctx.repo_dir)
    for entry_point, candidates in group_candidates(inventory, scan)[:MAX_VERIFICATION_TASKS]:
        artifact, record = run_task(ctx, entry_point, candidates, extra_tools=[scan_tool])
        records.append(record)
        if artifact is not None:
            artifacts.append(artifact)
    return artifacts, records


__all__ = ["run", "run_task", "group_candidates", "StageFailure", "finish", "new_record"]
