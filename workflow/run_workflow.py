"""Run the workflow: discovery -> scan -> verification -> reporting.

From the repository root, with the course virtual environment:
    python -m workflow.run_workflow                       # all stages
    python -m workflow.run_workflow --inventory fixtures/sample_inventory.json --stop-after scan
    python -m workflow.run_workflow --inventory runs/<id>/inventory.json --candidates runs/<id>/candidates.json

Every run writes <output-dir>/<run-id>/: record.json (all stage records), one JSON file per stage
artifact (reusable with --inventory / --candidates), and report.md.

Stop rules (design §2): discovery or scan failing stops the run; each verification task fails on
its own; reporting runs if at least one verification task succeeded, receives only the supported
decisions (true_positives.json), and falls back to a plain report.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from uuid import uuid4

from .config import DEFAULT_TIMEOUT_SECONDS, PROJECT_DIR, STAGES, RunSettings
from .contracts import ScanCandidates, UploadInventory
from .scoring import (
    STAGE1_TRUTH, STAGE2_TRUTH, STAGE3_TRUTH, STAGE4_TRUTH, load_stage_truth,
    score_discovery, score_reporting, score_scan, score_verification,
)
from .stages import RunContext, discovery, reporting, scan, verification

ORDER = ("discovery", "scan", "verification", "reporting")


def score(record, folder, name, compute):
    """Run one scorer, store its result under record['scores'] and scores.json, and print a summary.

    A scoring failure is recorded, not raised: scoring never stops the run.
    """
    try:
        result = compute()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        result = {"error": exc.__class__.__name__, "detail": str(exc)[:300], "summary": f"not scored: {exc}"}
    record["scores"][name] = result
    save(folder, "scores.json", record["scores"])
    print(f"  score {name}: {result.get('summary', '')}")


def sha256_of(paths):
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(PROJECT_DIR).as_posix().encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def git_sha(folder):
    try:
        return subprocess.run(["git", "-C", str(folder), "rev-parse", "HEAD"], capture_output=True,
                              text=True, timeout=10).stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def configuration(settings: RunSettings):
    files = lambda folder, pattern: [p for p in (PROJECT_DIR / folder).rglob(pattern) if p.is_file()]
    return {
        "model": settings.model,
        "timeout_seconds_default": DEFAULT_TIMEOUT_SECONDS,
        "target": str(settings.vtm_dir.name),
        "target_sha": git_sha(settings.vtm_dir),
        "workflow_sha": git_sha(PROJECT_DIR),
        "prompts_sha256": sha256_of(files("prompts", "*.md")),
        "skills_sha256": sha256_of(files("skills", "*")),
        "rules_sha256": sha256_of(files("skills/semgrep-upload-scan/rules", "*.yaml")),
        "stages": {name: {"limits": vars(s.limits), "tools": list(s.tools), "skills": list(s.skills)}
                   for name, s in STAGES.items()},
    }


def make_model(settings: RunSettings):
    from .course import create_chat_model

    # format=None: the harness asks for JSON in the prompt and validates it in Python.
    return create_chat_model(settings.model, format=None, default_timeout=DEFAULT_TIMEOUT_SECONDS)


def save(folder: Path, name: str, data):
    path = folder / name
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


def run(args):
    settings = RunSettings()
    if args.vtm_dir:
        settings.vtm_dir = args.vtm_dir.resolve()
    if args.model:
        settings.model = args.model
    if args.output_dir:
        settings.output_dir = args.output_dir.resolve()
    if not (settings.vtm_dir / "manage.py").is_file():
        sys.exit(f"Target repository not found at {settings.vtm_dir} (set VTM_DIR or --vtm-dir)")

    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:6]
    folder = settings.output_dir / run_id
    folder.mkdir(parents=True, exist_ok=True)
    stop_after = ORDER.index(args.stop_after)
    needs_model = (args.inventory is None and stop_after >= 0) or stop_after >= ORDER.index("verification")
    ctx = RunContext(settings=settings, model=make_model(settings) if needs_model else None, run_id=run_id)

    record = {"run_id": run_id, "started_at": datetime.now(UTC).isoformat(), "configuration": configuration(settings),
              "stages": [], "verification_tasks": [], "scores": {}, "status": "running"}
    started = perf_counter()

    def done(status):
        record.update(status=status, seconds=round(perf_counter() - started, 3))
        save(folder, "record.json", record)
        print(f"\nRun {run_id}: {status}. Saved to {folder}")
        return 0 if status == "complete" else 1

    def stage_line(stage_record):
        print(f"  {stage_record['stage']:<12} {stage_record['status']:<9} {stage_record.get('error') or ''}"
              f"  ({stage_record.get('seconds')} s, {stage_record['model_invocations']} model calls, "
              f"{len(stage_record['tool_requests'])} tool calls)")

    # 1. Discovery
    if args.inventory:
        raw_inventory = args.inventory.read_text(encoding="utf-8")
        loaded = {"stage": "discovery", "status": "loaded", "source": str(args.inventory)}
        try:
            inventory = UploadInventory.model_validate_json(raw_inventory)
        except ValueError as exc:
            # Stage 2 reads discovery output leniently, so a file that fails the strict contract
            # (e.g. hand-edited or raw model text) can still be scanned. Later stages need it valid.
            if stop_after > ORDER.index("scan"):
                sys.exit(f"{args.inventory} does not match UploadInventory ({exc.__class__.__name__}); "
                         "fix it, or use --stop-after scan to scan it leniently")
            inventory = None
            loaded.update(status="loaded_unvalidated", warning=str(exc)[:500])
        record["stages"].append(loaded)
    else:
        inventory, stage_record = discovery.run(ctx)
        record["stages"].append(stage_record)
        stage_line(stage_record)
        if inventory is None:
            return done("failed_discovery")
    if inventory is not None:
        save(folder, "inventory.json", inventory.model_dump(mode="json"))
        score(record, folder, "discovery",
              lambda: score_discovery(inventory, load_stage_truth(STAGE1_TRUTH)))
    if stop_after == ORDER.index("discovery"):
        return done("complete")

    # 2. Scan
    if args.candidates:
        candidates = ScanCandidates.model_validate_json(args.candidates.read_text(encoding="utf-8"))
        record["stages"].append({"stage": "scan", "status": "loaded", "source": str(args.candidates)})
    else:
        candidates, stage_record = scan.run(ctx, inventory if inventory is not None else raw_inventory)
        record["stages"].append(stage_record)
        stage_line(stage_record)
        if candidates is None:
            return done("failed_scan")
    save(folder, "candidates.json", candidates.model_dump(mode="json"))
    score(record, folder, "scan", lambda: score_scan(candidates, load_stage_truth(STAGE2_TRUTH)))
    if stop_after == ORDER.index("scan"):
        return done("complete")
    if not candidates.candidates:
        save(folder, "report.md", "# Unrestricted file upload assessment\n\nThe Semgrep scan of the "
             f"{len(candidates.scanned_files)} files discovery reported found no candidates.\n")
        return done("complete_no_candidates")

    # 3. Verification
    verifications, task_records = verification.run(ctx, inventory, candidates)
    record["verification_tasks"] = task_records
    for task in task_records:
        stage_line(task)
    save(folder, "decisions.json", [v.model_dump(mode="json") for v in verifications])
    score(record, folder, "verification",
          lambda: score_verification(candidates, verifications, load_stage_truth(STAGE3_TRUTH)))
    if not verifications:
        return done("failed_verification")
    if stop_after == ORDER.index("verification"):
        return done("complete")

    # Only the true positives (supported decisions) go to reporting. decisions.json, the scores and the
    # report's decision ledger keep every decision.
    confirmed = verification.true_positives(verifications)
    save(folder, "true_positives.json", [v.model_dump(mode="json") for v in confirmed])
    print(f"  true positives passed to reporting: {sum(len(v.decisions) for v in confirmed)} of "
          f"{sum(len(v.decisions) for v in verifications)} decisions")

    # 4. Reporting
    entry_points = [e.model_dump(mode="json") for e in inventory.entry_points]
    report, stage_record = reporting.run(ctx, confirmed, entry_points)
    record["stages"].append(stage_record)
    stage_line(stage_record)
    if report is not None:
        save(folder, "report.json", report.model_dump(mode="json"))
    save(folder, "report.md", reporting.render_markdown(report, verifications))
    score(record, folder, "reporting",
          lambda: score_reporting(report, verifications, load_stage_truth(STAGE4_TRUTH)))
    return done("complete" if report is not None else "complete_with_fallback_report")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vtm-dir", type=Path, help="Target repository (default: ../vtm or $VTM_DIR)")
    parser.add_argument("--model", help="Model ID (default: deepseek-v4.1-flash-1017 or $WORKFLOW_MODEL)")
    parser.add_argument("--output-dir", type=Path, help="Where run folders are written")
    parser.add_argument("--inventory", type=Path, help="Skip discovery and load this UploadInventory JSON")
    parser.add_argument("--candidates", type=Path, help="Skip the scan and load this ScanCandidates JSON")
    parser.add_argument("--stop-after", choices=ORDER, default="reporting")
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
