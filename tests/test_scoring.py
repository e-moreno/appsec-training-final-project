"""Scorer tests for all four stages. Offline: no Semgrep, no model calls, no VTM checkout needed."""

import json
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (course on sys.path)
from workflow.contracts import Report, ScanCandidates, UploadInventory, VerificationArtifact
from workflow.scoring import (
    LINE_TOLERANCE, STAGE1_TRUTH, STAGE2_TRUTH, STAGE3_TRUTH, STAGE4_TRUTH,
    load_stage_truth, rule_cwes, score_discovery, score_reporting, score_scan, score_verification,
)

PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "fixtures" / "sample_candidates.json"
SAMPLE_INVENTORY = PROJECT / "fixtures" / "sample_inventory.json"
SCOPE = ["CWE-434", "CWE-78", "CWE-22", "CWE-862", "CWE-918"]
SCORED_IDS = ["K1", "K2", "K3", "K4", "K5", "K6"]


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


def by_id(items, item_id):
    return next(item for item in items if item["id"] == item_id)


class TruthTests(unittest.TestCase):
    def test_stage2_scores_the_six_upload_entries(self):
        self.assertEqual([entry["id"] for entry in load_stage_truth(STAGE2_TRUTH)["scored"]], SCORED_IDS)

    def test_every_stage_truth_file_is_scoped_to_the_upload_classes(self):
        for name in (STAGE1_TRUTH, STAGE2_TRUTH, STAGE3_TRUTH, STAGE4_TRUTH):
            with self.subTest(name=name):
                self.assertEqual(load_stage_truth(name)["scope"]["scored_cwe"], SCOPE)


class PackTests(unittest.TestCase):
    def test_pack_has_eight_rules_and_each_rule_maps_to_one_cwe(self):
        cwes = rule_cwes()
        self.assertEqual(len(cwes), 8)
        self.assertEqual(cwes["django-upload-helper-os-system-command"], "CWE-78")
        self.assertEqual(cwes["django-upload-helper-path-traversal"], "CWE-22")
        self.assertEqual(cwes["django-media-served-without-auth"], "CWE-862")
        self.assertEqual(cwes["django-upload-url-ssrf"], "CWE-918")
        self.assertEqual(cwes["django-upload-client-controlled-filename"], "CWE-434")

    def test_every_scored_cwe_is_emitted_by_some_rule(self):
        self.assertEqual(set(rule_cwes().values()), set(SCOPE))


class ScoreScanTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_stage_truth(STAGE2_TRUTH)

    def test_sample_candidates_find_every_scored_entry(self):
        result = score_scan(ScanCandidates.model_validate(json.loads(SAMPLE.read_text())), self.truth)
        self.assertEqual(result["found"], SCORED_IDS)
        self.assertEqual(result["missed"], [])
        self.assertEqual(result["not_matchable_by_pack"], [])
        self.assertEqual(result["recall"], {"numerator": 6, "denominator": 6, "value": 1.0})
        # Same CWE and location: forms.py:68 (C-1, C-7), views.py:282 (C-6), forms.py:85 (C-10), views.py:821 (C-14).
        self.assertEqual(result["matches"]["K4"], ["C-1", "C-6", "C-7", "C-10", "C-14"])
        self.assertEqual(result["matches"]["K3"], ["C-2", "C-8", "C-11"])  # path-traversal rule only
        # CWE-434 helper and media candidates that match no CWE-434 entry location:
        # C-3, C-9, C-12 (misc.py:21, 60, 41) and C-15 (urls.py:41).
        self.assertEqual(result["unmatched_candidates"], ["C-3", "C-9", "C-12", "C-15"])

    def test_line_tolerance_edges(self):
        # K4 locations: forms.py:68 and views.py:280
        inside = scan(candidate("C-1", "taskManager/forms.py", 68 + LINE_TOLERANCE))
        outside = scan(candidate("C-1", "taskManager/forms.py", 68 + LINE_TOLERANCE + 1))
        self.assertEqual(score_scan(inside, self.truth)["found"], ["K4"])
        self.assertIn("K4", score_scan(outside, self.truth)["missed"])

    def test_range_overlapping_the_entry_matches(self):
        result = score_scan(scan(candidate("C-1", "taskManager/views.py", 270, 285)), self.truth)
        self.assertEqual(result["found"], ["K4"])

    def test_same_line_in_another_file_does_not_match(self):
        result = score_scan(scan(candidate("C-1", "taskManager/misc.py", 68)), self.truth)
        self.assertIn("K4", result["missed"])
        self.assertEqual(result["unmatched_candidates"], ["C-1"])

    def test_no_candidates_means_zero_recall(self):
        result = score_scan(scan(), self.truth)
        self.assertEqual(result["recall"], {"numerator": 0, "denominator": 6, "value": 0.0})

    def test_pack_candidates_do_not_match_entries_with_another_cwe(self):
        # misc.py:26 is inside K1 (CWE-78, misc.py:24-29). The pack emits CWE-434 only, so it is unmatched.
        result = score_scan(scan(candidate("C-1", "taskManager/misc.py", 26)), self.truth)
        self.assertEqual(result["scored_entries"], SCORED_IDS)
        self.assertEqual(result["found"], [])
        self.assertEqual(result["unmatched_candidates"], ["C-1"])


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
        self.assertEqual(record["scores"]["scan"]["found"], SCORED_IDS)
        self.assertEqual(record["scores"]["scan"]["recall"]["value"], 1.0)
        self.assertTrue((run_folder / "scores.json").is_file())
        self.assertIn("score scan: scored entries found 6/6", printed.getvalue())


def decision(candidate_id, outcome, ref):
    return {"candidate_id": candidate_id, "outcome": outcome, "explanation": "e",
            "evidence": [ref] if outcome != "unresolved" else [],
            "unresolved_assumptions": ["x"] if outcome == "unresolved" else []}


def verification(*decisions_):
    return VerificationArtifact.model_validate({"status": "complete", "decisions": list(decisions_),
                                                "related_observations": []})


def ref(file, start, end=None):
    return {"file": file, "start_line": start, "end_line": end or start}


class DiscoveryScoreTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_stage_truth(STAGE1_TRUTH)
        self.data = json.loads(SAMPLE_INVENTORY.read_text())

    def test_sample_inventory_finds_both_upload_routes(self):
        result = score_discovery(UploadInventory.model_validate(self.data), self.truth)
        self.assertEqual(result["found"], ["U1", "U2"])
        self.assertEqual(result["recall"]["value"], 1.0)
        self.assertEqual(result["matches"]["U1"], ["EP-1", "EP-2"])  # file and URL branch: one route
        self.assertEqual(result["false_entries"], [])
        self.assertEqual(result["settings_found"], ["U3"])
        self.assertEqual(result["helpers_found"], ["U4"])

    def test_non_upload_route_listed_is_a_false_entry(self):
        data = json.loads(json.dumps(self.data))
        extra = dict(data["entry_points"][0], id="EP-4", full_path="/api/files/", view="FileViewSet")
        data["entry_points"].append(extra)
        result = score_discovery(UploadInventory.model_validate(data), self.truth)
        self.assertEqual(result["false_entries"], ["EP-4"])
        self.assertEqual(result["unscored_entries"], [])

    def test_missing_upload_route_is_a_miss(self):
        data = json.loads(json.dumps(self.data))
        data["entry_points"] = [e for e in data["entry_points"] if e["id"] != "EP-3"]
        result = score_discovery(UploadInventory.model_validate(data), self.truth)
        self.assertEqual(result["missed"], ["U2"])
        self.assertEqual(result["recall"]["value"], 0.5)


class VerificationScoreTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_stage_truth(STAGE3_TRUTH)
        self.candidates = ScanCandidates.model_validate(json.loads(SAMPLE.read_text()))

    def test_supported_k4_and_rejected_rest(self):
        decisions = [decision(c.id, "supported" if c.id == "C-1" else "rejected", c.location.model_dump())
                     for c in self.candidates.candidates]
        result = score_verification(self.candidates, [verification(*decisions)], self.truth)
        self.assertEqual(by_id(result["known"], "K4")["verdict"], "correct")
        self.assertEqual(result["known_recall"], {"numerator": 1, "denominator": 6, "value": 1 / 6})
        self.assertEqual({item["verdict"] for item in result["safe"]}, {"correct"})  # absent or rejected
        self.assertEqual(result["supported_precision"]["value"], 1.0)

    def test_no_decisions_is_a_miss(self):
        result = score_verification(self.candidates, [], self.truth)
        k4 = by_id(result["known"], "K4")
        self.assertEqual(k4["verdict"], "miss")
        self.assertEqual(k4["outcomes"], {"C-1": "no_decision", "C-6": "no_decision", "C-7": "no_decision",
                                          "C-10": "no_decision", "C-14": "no_decision"})
        self.assertEqual(result["known_recall"]["value"], 0.0)

    def test_supported_on_a_safe_location_is_a_false_alarm(self):
        candidates = ScanCandidates.model_validate({
            "candidates": [{"id": "C-9", "entry_point_id": "EP-1", "rule_id": "django-upload-client-controlled-filename",
                            "severity": "ERROR", "message": "m", "location": ref("taskManager/views.py", 262)}],
            "scanned_files": [], "warnings": [], "scan_errors": 0, "rules_sha256": "x", "semgrep_version": "t"})
        result = score_verification(candidates, [verification(decision("C-9", "supported", ref("taskManager/views.py", 262)))],
                                    self.truth)
        self.assertEqual(by_id(result["safe"], "S3")["verdict"], "false_alarm")
        # views.py:262 is also within 3 lines of S1 (259-261), so S1 is a false alarm too.
        self.assertEqual(by_id(result["safe"], "S1")["verdict"], "false_alarm")
        self.assertIn("safe false alarms 2/3", result["summary"])


class ReportingScoreTests(unittest.TestCase):
    def setUp(self):
        self.truth = load_stage_truth(STAGE4_TRUTH)
        self.verifications = [verification(decision("C-1", "supported", ref("taskManager/forms.py", 68)))]

    def report(self, *findings):
        return Report.model_validate({"status": "complete", "summary": "s", "findings": list(findings),
                                      "limitations": []})

    def finding(self, fid, cwe, *evidence, decision_ids=("C-1",)):
        return {"id": fid, "decision_ids": list(decision_ids), "title": "t", "cwe": cwe, "severity": "high",
                "endpoint": "/taskManager/1/upload/", "evidence": [ref(*e) for e in evidence],
                "prerequisites": "p", "impact": "i", "remediation": "r"}

    def test_k4_finding_is_found(self):
        report = self.report(self.finding("F-1", "CWE-434", ("taskManager/forms.py", 68)))
        result = score_reporting(report, self.verifications, self.truth)
        self.assertEqual(result["found"], ["F-K4"])
        self.assertEqual(result["recall"], {"numerator": 1, "denominator": 6, "value": 1 / 6})
        self.assertEqual(result["forbidden_citations"], [])
        self.assertEqual(result["out_of_scope_findings"], [])

    def test_command_injection_finding_on_upload_path_is_found(self):
        report = self.report(self.finding("F-1", "CWE-78", ("taskManager/misc.py", 26)))
        result = score_reporting(report, self.verifications, self.truth)
        self.assertEqual(result["found"], ["F-K1"])
        self.assertEqual(result["out_of_scope_findings"], [])

    def test_citing_safe_evidence_and_out_of_scope_cwe_is_flagged(self):
        report = self.report(
            self.finding("F-1", "CWE-434", ("taskManager/forms.py", 68)),
            self.finding("F-2", "CWE-89", ("taskManager/views.py", 260)),  # SQL injection: outside the scope
        )
        result = score_reporting(report, self.verifications, self.truth)
        # views.py:260 is inside S1 (259-261) and within 3 lines of S3 (262), so both are forbidden.
        self.assertEqual(result["forbidden_citations"],
                         [{"finding": "F-2", "evidence": "S1"}, {"finding": "F-2", "evidence": "S3"}])
        self.assertEqual(result["out_of_scope_findings"], ["F-2"])

    def test_finding_on_unsupported_decision_is_flagged(self):
        report = self.report(self.finding("F-1", "CWE-434", ("taskManager/forms.py", 68), decision_ids=("C-9",)))
        result = score_reporting(report, self.verifications, self.truth)
        self.assertEqual(result["unsupported_decisions"], [{"finding": "F-1", "decision_ids": ["C-9"]}])

    def test_no_report_is_not_scored(self):
        result = score_reporting(None, self.verifications, self.truth)
        self.assertEqual(result["status"], "not_scored")


class FullRunScoreTests(unittest.TestCase):
    """A whole run, offline: the model stages are stubbed, so all four scores are written."""

    def test_all_four_stages_are_scored_in_one_run(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock

        from workflow import run_workflow
        from workflow.stages import reporting, verification

        candidates = json.loads(SAMPLE.read_text())["candidates"]
        decisions = [decision(c["id"], "supported" if c["id"] == "C-1" else "rejected", c["location"])
                     for c in candidates]
        artifact = VerificationArtifact.model_validate({"status": "complete", "decisions": decisions,
                                                        "related_observations": []})
        report = Report.model_validate({"status": "complete", "summary": "s", "limitations": [],
                                        "findings": [{"id": "F-1", "decision_ids": ["C-1"], "title": "Upload",
                                                      "cwe": "CWE-434", "severity": "high",
                                                      "endpoint": "/taskManager/1/upload/",
                                                      "evidence": [ref("taskManager/forms.py", 68)],
                                                      "prerequisites": "p", "impact": "i", "remediation": "r"}]})
        ok = {"status": "complete", "error": None, "seconds": 0.0, "model_invocations": 0, "tool_requests": []}
        output = Path(tempfile.mkdtemp(prefix="full-score-run-"))
        with mock.patch.object(run_workflow, "make_model", return_value=None), \
                mock.patch.object(verification, "run", return_value=([artifact], [dict(ok, stage="verification")])), \
                mock.patch.object(reporting, "run", return_value=(report, dict(ok, stage="reporting"))), \
                contextlib.redirect_stdout(io.StringIO()):
            code = run_workflow.main([
                "--vtm-dir", str(tests.helpers.fake_repo()), "--output-dir", str(output),
                "--inventory", str(PROJECT / "fixtures" / "sample_inventory.json"),
                "--candidates", str(SAMPLE),
            ])
        self.assertEqual(code, 0)
        (run_folder,) = output.iterdir()
        record = json.loads((run_folder / "record.json").read_text())
        self.assertEqual(set(record["scores"]), {"discovery", "scan", "verification", "reporting"})
        self.assertEqual(record["scores"]["discovery"]["found"], ["U1", "U2"])
        self.assertEqual(record["scores"]["scan"]["found"], SCORED_IDS)
        self.assertEqual(record["scores"]["verification"]["known_recall"]["numerator"], 1)
        self.assertEqual(record["scores"]["verification"]["known_recall"]["denominator"], 6)
        self.assertEqual(record["scores"]["reporting"]["found"], ["F-K4"])


if __name__ == "__main__":
    unittest.main()
