"""Stage 2 scorer tests. Offline: no Semgrep, no model calls, no VTM checkout needed."""

import json
import re
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (course on sys.path)
from workflow.contracts import ScanCandidates
from workflow.scoring import GROUND_TRUTH, LINE_TOLERANCE, PACK_CWE, load_ground_truth, score_scan, scored_entries

PROJECT = Path(__file__).resolve().parents[1]
RULES = PROJECT / "skills" / "semgrep-upload-scan" / "rules" / "django-unrestricted-upload.yaml"
SAMPLE = PROJECT / "fixtures" / "sample_candidates.json"


def candidate(cid, file, start, end=None):
    return {
        "id": cid, "entry_point_id": "EP-1", "rule_id": "django-upload-client-controlled-filename",
        "severity": "ERROR", "message": "m",
        "location": {"file": file, "start_line": start, "end_line": end or start},
    }


def scan(*candidates_):
    return ScanCandidates.model_validate({
        "candidates": list(candidates_), "scanned_files": ["taskManager/views.py"], "warnings": [],
        "scan_errors": 0, "rules_sha256": "x", "semgrep_version": "test",
    })


class TruthTests(unittest.TestCase):
    def test_only_k4_is_scored(self):
        self.assertEqual([entry["id"] for entry in scored_entries(load_ground_truth())], ["K4"])

    def test_ground_truth_file_exists(self):
        self.assertTrue(GROUND_TRUTH.is_file())


class PackTests(unittest.TestCase):
    def test_every_rule_is_cwe_434(self):
        """The scorer treats every pack candidate as CWE-434, so the pack must stay CWE-434 only."""
        cwes = re.findall(r'cwe:\s*"(CWE-\d+)', RULES.read_text(encoding="utf-8"))
        self.assertEqual(len(cwes), 4)
        self.assertEqual(set(cwes), {PACK_CWE})


class ScoreScanTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_ground_truth()

    def test_sample_candidates_find_k4(self):
        result = score_scan(ScanCandidates.model_validate(json.loads(SAMPLE.read_text())), self.truth)
        self.assertEqual(result["found"], ["K4"])
        self.assertEqual(result["missed"], [])
        self.assertEqual(result["recall"]["value"], 1.0)
        # Project files: C-1 and C-4 are forms.py:68 for EP-1 and EP-2; C-3 is views.py:282.
        # Profile picture: C-6 is forms.py:85 and C-8 is views.py:821.
        self.assertEqual(result["matches"]["K4"], ["C-1", "C-3", "C-4", "C-6", "C-8"])

    def test_line_tolerance_edges(self):
        # K4 locations: forms.py:68 and views.py:280
        inside = scan(candidate("C-1", "taskManager/forms.py", 68 + LINE_TOLERANCE))
        outside = scan(candidate("C-1", "taskManager/forms.py", 68 + LINE_TOLERANCE + 1))
        self.assertEqual(score_scan(inside, self.truth)["found"], ["K4"])
        self.assertEqual(score_scan(outside, self.truth)["missed"], ["K4"])

    def test_range_overlapping_the_entry_matches(self):
        result = score_scan(scan(candidate("C-1", "taskManager/views.py", 270, 285)), self.truth)
        self.assertEqual(result["found"], ["K4"])

    def test_same_line_in_another_file_does_not_match(self):
        result = score_scan(scan(candidate("C-1", "taskManager/misc.py", 68)), self.truth)
        self.assertEqual(result["missed"], ["K4"])
        self.assertEqual(result["unmatched_candidates"], ["C-1"])

    def test_no_candidates_means_zero_recall(self):
        result = score_scan(scan(), self.truth)
        self.assertEqual(result["recall"], {"numerator": 0, "denominator": 1, "value": 0.0})

    def test_out_of_scope_entries_are_not_counted(self):
        # K1 (misc.py:24-29) is not scored, so a candidate there is unmatched, not a found entry.
        result = score_scan(scan(candidate("C-1", "taskManager/misc.py", 26)), self.truth)
        self.assertEqual(result["scored_entries"], ["K4"])
        self.assertEqual(result["found"], [])


class RunWiringTests(unittest.TestCase):
    """The orchestrator scores the scan and writes it to the run record. Offline, no model."""

    def test_scan_stop_writes_score_to_record(self):
        import contextlib
        import io
        import tempfile

        from workflow import run_workflow

        output = Path(tempfile.mkdtemp(prefix="score-run-"))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            code = run_workflow.main([
                "--vtm-dir", str(tests.helpers.fake_repo()),
                "--output-dir", str(output),
                "--inventory", str(PROJECT / "fixtures" / "sample_inventory.json"),
                "--candidates", str(SAMPLE),
                "--stop-after", "scan",
            ])
        self.assertEqual(code, 0)
        (run_folder,) = output.iterdir()
        record = json.loads((run_folder / "record.json").read_text())
        self.assertEqual(record["scores"]["scan"]["found"], ["K4"])
        self.assertEqual(record["scores"]["scan"]["recall"]["value"], 1.0)
        self.assertTrue((run_folder / "scores.json").is_file())
        self.assertIn("scan recall (CWE-434): 1/1", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
