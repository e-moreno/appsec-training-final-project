"""Offline tests for contracts, stage plumbing and the orchestrator."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

import tests.helpers  # noqa: F401  (course on sys.path)
from workflow import run_workflow
from workflow.contracts import Decision, Report, ScanCandidates, UploadInventory, VerificationArtifact
from workflow.harness import skill_path
from workflow.stages import reporting, verification

PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "fixtures" / "sample_inventory.json"
REF = {"file": "taskManager/views.py", "start_line": 282, "end_line": 282}


def candidates(entry_point_id="EP-1"):
    return ScanCandidates.model_validate({
        "candidates": [{"id": "C-1", "entry_point_id": entry_point_id, "rule_id": "r", "severity": "ERROR",
                        "message": "m", "location": REF}],
        "scanned_files": ["taskManager/views.py"], "warnings": [], "scan_errors": 0, "rules_sha256": "x", "semgrep_version": "1.188.0",
    })


def decision(outcome="supported"):
    return {"candidate_id": "C-1", "outcome": outcome, "explanation": "e", "evidence": [REF],
            "unresolved_assumptions": []}


class ContractTests(unittest.TestCase):
    def test_sample_inventory_matches_the_contract(self):
        inventory = UploadInventory.model_validate_json(SAMPLE.read_text())
        self.assertEqual([e.id for e in inventory.entry_points], ["EP-1", "EP-2", "EP-3"])

    def test_extra_fields_and_inconsistent_decisions_are_rejected(self):
        with self.assertRaises(ValidationError):
            UploadInventory.model_validate({**json.loads(SAMPLE.read_text()), "extra": 1})
        with self.assertRaises(ValidationError):
            Decision.model_validate({**decision("unresolved"), "evidence": []})
        with self.assertRaises(ValidationError):
            Decision.model_validate({**decision("supported"), "unresolved_assumptions": ["x"]})

    def test_all_configured_skills_exist(self):
        from workflow.config import STAGES
        for stage in STAGES.values():
            for name in stage.skills:
                self.assertTrue((skill_path(name) / "SKILL.md").is_file(), name)


class StageTests(unittest.TestCase):
    def test_candidates_are_grouped_per_entry_point(self):
        inventory = UploadInventory.model_validate_json(SAMPLE.read_text())
        groups = verification.group_candidates(inventory, candidates("EP-1"))
        self.assertEqual([(ep.id, [c.id for c in items]) for ep, items in groups], [("EP-1", ["C-1"])])

    def test_report_findings_must_come_from_supported_decisions(self):
        verified = [VerificationArtifact.model_validate({"status": "complete", "decisions": [decision()],
                                                         "related_observations": []})]
        finding = {"id": "F-1", "decision_ids": ["C-1"], "title": "t", "cwe": "CWE-434", "severity": "high",
                   "endpoint": "/x", "evidence": [REF], "prerequisites": "p", "impact": "i", "remediation": "r"}
        good = Report.model_validate({"status": "complete", "summary": "s", "findings": [finding], "limitations": []})
        self.assertEqual(reporting.check_report(good, verified), [])
        bad = good.model_copy(update={"findings": [good.findings[0].model_copy(update={
            "evidence": [good.findings[0].evidence[0].model_copy(update={"start_line": 1, "end_line": 1})]})]})
        self.assertTrue(reporting.check_report(bad, verified))
        self.assertIn("C-1", reporting.render_markdown(None, verified))


class OrchestratorTests(unittest.TestCase):
    def test_run_stops_after_failed_scan_and_saves_the_record(self):
        out = Path(tempfile.mkdtemp())
        failed = {"stage": "scan", "status": "failed", "error": "semgrep_missing", "seconds": 0,
                  "model_invocations": 0, "tool_requests": []}
        with patch.object(run_workflow.scan, "run", return_value=(None, failed)):
            code = run_workflow.main(["--inventory", str(SAMPLE), "--stop-after", "scan", "--output-dir", str(out)])
        self.assertEqual(code, 1)
        record = json.loads(next(out.rglob("record.json")).read_text())
        self.assertEqual(record["status"], "failed_scan")
        self.assertEqual([s["stage"] for s in record["stages"]], ["discovery", "scan"])
        self.assertTrue((next(out.iterdir()) / "inventory.json").is_file())

    def test_full_run_with_stubbed_stages_writes_a_report(self):
        out = Path(tempfile.mkdtemp())
        inventory = UploadInventory.model_validate_json(SAMPLE.read_text())
        verified = VerificationArtifact.model_validate({"status": "complete", "decisions": [decision()],
                                                        "related_observations": []})
        rec = lambda stage: {"stage": stage, "status": "complete", "error": None, "seconds": 0,
                             "model_invocations": 0, "tool_requests": []}
        with patch.object(run_workflow, "make_model", return_value=object()), \
             patch.object(run_workflow.discovery, "run", return_value=(inventory, rec("discovery"))), \
             patch.object(run_workflow.scan, "run", return_value=(candidates(), rec("scan"))), \
             patch.object(run_workflow.verification, "run", return_value=([verified], [rec("verification")])), \
             patch.object(run_workflow.reporting, "run", return_value=(None, rec("reporting"))):
            code = run_workflow.main(["--output-dir", str(out)])
        folder = next(out.iterdir())
        self.assertEqual(code, 1)  # fallback report => not a clean "complete"
        self.assertEqual(json.loads((folder / "record.json").read_text())["status"], "complete_with_fallback_report")
        self.assertIn("C-1", (folder / "report.md").read_text())


if __name__ == "__main__":
    unittest.main()
