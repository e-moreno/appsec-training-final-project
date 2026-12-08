"""Stage 2 scorer: how many scored known entries the Semgrep scan found.

Scope is CWE-434 only (scope.scored_cwe in fixtures/ground-truth/file-upload-ground-truth.json).
Scoring is recall per known entry. Candidates that match no entry are listed, not counted as false
alarms here: stage 3 decides those.

Matching follows the answer key: same file, and the candidate's lines within LINE_TOLERANCE of the
entry's lines. Every rule in the pack is CWE-434 (checked in tests/test_scoring.py), so a candidate
from the pack counts as CWE-434 without a per-rule lookup.
"""

import json
from pathlib import Path

from .contracts import ScanCandidates
from .evaluation import rate

PROJECT_DIR = Path(__file__).resolve().parents[1]
GROUND_TRUTH = PROJECT_DIR / "fixtures" / "ground-truth" / "file-upload-ground-truth.json"
LINE_TOLERANCE = 3  # answer key: "within 3 lines of the location"
PACK_CWE = "CWE-434"


def load_ground_truth(path: Path = GROUND_TRUTH) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def scored_entries(truth: dict) -> list[dict]:
    """Known entries marked scored whose CWE is in the scored scope."""
    scored_cwe = set(truth["scope"]["scored_cwe"])
    return [entry for entry in truth["known"] if entry.get("scored") and entry["cwe"] in scored_cwe]


def _near(candidate_file: str, start: int, end: int, location: dict) -> bool:
    return (candidate_file == location["file"]
            and start <= location["end_line"] + LINE_TOLERANCE
            and end >= location["start_line"] - LINE_TOLERANCE)


def score_scan(candidates: ScanCandidates, truth: dict) -> dict:
    """Recall per scored known entry, with the candidates that matched each one."""
    entries = scored_entries(truth)
    matches: dict[str, list[str]] = {entry["id"]: [] for entry in entries}
    unmatched = []

    for candidate in candidates.candidates:
        ref = candidate.location
        hit = False
        for entry in entries:
            if any(_near(ref.file, ref.start_line, ref.end_line, location) for location in entry["locations"]):
                matches[entry["id"]].append(candidate.id)
                hit = True
        if not hit:
            unmatched.append(candidate.id)

    found = sorted(entry_id for entry_id, ids in matches.items() if ids)
    missed = sorted(entry_id for entry_id, ids in matches.items() if not ids)
    return {
        "cwe": PACK_CWE,
        "scored_entries": sorted(matches),
        "found": found,
        "missed": missed,
        "recall": rate(len(found), len(matches)),
        "matches": {entry_id: ids for entry_id, ids in matches.items() if ids},
        "unmatched_candidates": unmatched,
    }
