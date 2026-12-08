"""Scorers for the four stages. Each takes a stage's output and its ground-truth file and returns a dict.

Scope is file upload and the vulnerabilities it leads to (see scope.scored_cwe in each stage file). run_workflow.py writes
each result to record.json and scores.json.
Scoring never stops a run: the orchestrator records any error and carries on.

Matching uses the answer key's rule: same file, and the lines within LINE_TOLERANCE of the entry.
"""

import json
import re
from pathlib import Path

import yaml

from .contracts import Report, ScanCandidates, UploadInventory, VerificationArtifact
from .evaluation import rate

PROJECT_DIR = Path(__file__).resolve().parents[1]
GROUND_TRUTH_DIR = PROJECT_DIR / "fixtures" / "ground-truth"
RULES_FILE = PROJECT_DIR / "skills" / "semgrep-upload-scan" / "rules" / "django-unrestricted-upload.yaml"
STAGE2_TRUTH = "stage2-scan.json"
STAGE1_TRUTH = "stage1-discovery-upload.json"
STAGE3_TRUTH = "stage3-verification.json"
STAGE4_TRUTH = "stage4-reporting.json"
LINE_TOLERANCE = 3  # answer key: "within 3 lines of the location"


def load_ground_truth(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def rule_cwes(path: Path = RULES_FILE) -> dict[str, str]:
    """Rule id -> CWE id, read from each rule's metadata.cwe (for example "CWE-78: ..." -> "CWE-78")."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return {rule["id"]: rule["metadata"]["cwe"].split(":")[0].strip() for rule in data["rules"]}


def load_stage_truth(name: str) -> dict:
    return load_ground_truth(GROUND_TRUTH_DIR / name)


def _near(file: str, start: int, end: int, location: dict) -> bool:
    return (file == location["file"]
            and start <= location["end_line"] + LINE_TOLERANCE
            and end >= location["start_line"] - LINE_TOLERANCE)


def _near_any(file: str, start: int, end: int, locations: list[dict]) -> bool:
    return any(_near(file, start, end, location) for location in locations)


def _norm_route(route: str) -> str:
    """'/taskManager/<project_id>/upload/' and '/taskManager/{project_id}/upload' compare equal."""
    return re.sub(r"<[^>]+>|\{[^}]+\}", "{}", route).rstrip("/")


# ---- Stage 1 · Discovery -------------------------------------------------------------------------

def score_discovery(inventory: UploadInventory, truth: dict) -> dict:
    """Route recall for the upload entry points, false entries, settings and storage helpers."""
    entries = inventory.entry_points

    found, missed, matches = [], [], {}
    for item in truth["scored"]:
        hits = [e.id for e in entries
                if _norm_route(e.full_path) == _norm_route(item["route"]) and e.view == item["view"]]
        matches[item["id"]] = hits
        (found if hits else missed).append(item["id"])

    false_entries = []
    not_upload_ids = set()
    for item in truth["not_upload"]:
        hits = [e.id for e in entries if _norm_route(e.full_path) == _norm_route(item["route"])]
        false_entries.extend(hits)
        not_upload_ids.update(hits)

    matched_ids = {hit for hits in matches.values() for hit in hits} | not_upload_ids
    unscored = [e.id for e in entries if e.id not in matched_ids]

    settings_found = [item["id"] for item in truth["settings"]
                      if any(_near(o.source.file, o.source.start_line, o.source.end_line, item["location"])
                             for o in inventory.settings)]
    helpers_found = []
    for item in truth["helpers"]:
        name = item["name"]
        if any(helper == name or helper.endswith("." + name)
               for e in entries for helper in e.storage_helpers):
            helpers_found.append(item["id"])

    recall = rate(len(found), len(truth["scored"]))
    return {
        "found": found,
        "missed": missed,
        "matches": matches,
        "false_entries": false_entries,
        "unscored_entries": unscored,
        "settings_found": settings_found,
        "helpers_found": helpers_found,
        "recall": recall,
        "summary": f"upload routes found {len(found)}/{len(truth['scored'])}; "
                   f"false entries {len(false_entries)}",
    }


# ---- Stage 2 · Scan ------------------------------------------------------------------------------

def score_scan(candidates: ScanCandidates, truth: dict) -> dict:
    """Recall per scored known entry. A candidate matches when its rule's CWE and its location match."""
    entries = truth["scored"]
    cwe_by_rule = rule_cwes()
    pack_cwes = set(cwe_by_rule.values())
    matches: dict[str, list[str]] = {entry["id"]: [] for entry in entries}
    unmatched = []

    for candidate in candidates.candidates:
        ref = candidate.location
        cwe = cwe_by_rule.get(candidate.rule_id)
        hit = False
        for entry in entries:
            if entry["cwe"] == cwe and _near_any(ref.file, ref.start_line, ref.end_line, entry["locations"]):
                matches[entry["id"]].append(candidate.id)
                hit = True
        if not hit:
            unmatched.append(candidate.id)

    found = sorted(entry_id for entry_id, ids in matches.items() if ids)
    missed = sorted(entry_id for entry_id, ids in matches.items() if not ids)
    # Entries whose CWE no rule in the pack emits cannot be found until a rule is added.
    not_matchable = sorted(entry["id"] for entry in entries if entry["cwe"] not in pack_cwes)
    return {
        "pack_cwes": sorted(pack_cwes),
        "scored_entries": sorted(matches),
        "found": found,
        "missed": missed,
        "not_matchable_by_pack": not_matchable,
        "recall": rate(len(found), len(matches)),
        "matches": {entry_id: ids for entry_id, ids in matches.items() if ids},
        "unmatched_candidates": unmatched,
        "summary": f"scored entries found {len(found)}/{len(matches)} {found}",
    }


# ---- Stage 3 · Verification ----------------------------------------------------------------------

def score_verification(candidates: ScanCandidates, verifications: list[VerificationArtifact], truth: dict) -> dict:
    """Verdicts on the known entries (should be supported) and the safe entries (should not be)."""
    locations = {c.id: c.location for c in candidates.candidates}
    decisions = {d.candidate_id: d.outcome for v in verifications for d in v.decisions}

    def candidate_ids(entry):
        return [cid for cid, ref in locations.items()
                if _near_any(ref.file, ref.start_line, ref.end_line, entry["locations"])]

    known = []
    for entry in truth["known"]:
        ids = candidate_ids(entry)
        outcomes = {cid: decisions.get(cid, "no_decision") for cid in ids}
        verdict = "correct" if "supported" in outcomes.values() else "miss"
        known.append({"id": entry["id"], "candidates": ids, "outcomes": outcomes, "verdict": verdict})

    safe = []
    for entry in truth["safe"]:
        ids = candidate_ids(entry)
        outcomes = {cid: decisions.get(cid, "no_decision") for cid in ids}
        values = set(outcomes.values())
        if "supported" in values:
            verdict = "false_alarm"
        elif not ids or values <= {"rejected"}:
            verdict = "correct"  # absent or rejected: both acceptable for a safe entry
        elif "unresolved" in values:
            verdict = "unresolved"
        else:
            verdict = "no_decision"
        safe.append({"id": entry["id"], "candidates": ids, "outcomes": outcomes, "verdict": verdict})

    known_correct = sum(item["verdict"] == "correct" for item in known)
    safe_correct = sum(item["verdict"] == "correct" for item in safe)
    safe_false = sum(item["verdict"] == "false_alarm" for item in safe)
    return {
        "known": known,
        "safe": safe,
        "known_recall": rate(known_correct, len(known)),
        "safe_correct": rate(safe_correct, len(safe)),
        "supported_precision": rate(known_correct, known_correct + safe_false),
        "unresolved": sum(item["verdict"] == "unresolved" for item in safe + known),
        "summary": f"known supported {known_correct}/{len(known)}; "
                   f"safe false alarms {safe_false}/{len(safe)}",
    }


# ---- Stage 4 · Reporting -------------------------------------------------------------------------

def score_reporting(report: Report | None, verifications: list[VerificationArtifact], truth: dict) -> dict:
    """Expected findings reported once, no forbidden citations, no out-of-scope findings."""
    if report is None:
        return {"status": "not_scored", "summary": "not scored: no valid report"}

    supported = {d.candidate_id for v in verifications for d in v.decisions if d.outcome == "supported"}

    expected = []
    for item in truth["expected_findings"]:
        hits = [f.id for f in report.findings
                if f.cwe == item["cwe"]
                and any(_near_any(r.file, r.start_line, r.end_line, item["evidence_locations"]) for r in f.evidence)]
        expected.append({"id": item["id"], "findings": hits})
    found = [item["id"] for item in expected if item["findings"]]
    duplicates = {item["id"]: item["findings"][1:] for item in expected if len(item["findings"]) > 1}

    forbidden = set()
    for f in report.findings:
        for item in truth["forbidden_evidence"]:
            for r in f.evidence:
                if _near_any(r.file, r.start_line, r.end_line, item["locations"]):
                    forbidden.add((f.id, item["id"]))

    in_scope = set(truth["scope"]["scored_cwe"])
    out_of_scope = [f.id for f in report.findings if f.cwe not in in_scope]
    unsupported = [{"finding": f.id, "decision_ids": [d for d in f.decision_ids if d not in supported]}
                   for f in report.findings if any(d not in supported for d in f.decision_ids)]

    return {
        "expected": expected,
        "found": found,
        "duplicates": duplicates,
        "forbidden_citations": [{"finding": f, "evidence": e} for f, e in sorted(forbidden)],
        "out_of_scope_findings": out_of_scope,
        "unsupported_decisions": unsupported,
        "recall": rate(len(found), len(truth["expected_findings"])),
        "summary": f"expected findings reported {len(found)}/{len(truth['expected_findings'])}; "
                   f"forbidden citations {len(forbidden)}; out-of-scope findings {len(out_of_scope)}",
    }
