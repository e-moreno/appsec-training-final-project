"""Stage 3: Python validation of the agent's decisions, and true positives as the only handoff to stage 4.

Offline: a scripted model, no API calls.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import ScriptedModel, fake_repo, reply, tool_calls
from workflow import run_workflow
from workflow.config import MAX_VERIFICATION_TASKS, SCOPE_CWES, RunSettings
from workflow.contracts import ScanCandidates, UploadInventory, VerificationArtifact
from workflow.scoring import STAGE1_TRUTH, STAGE2_TRUTH, STAGE3_TRUTH, STAGE4_TRUTH, load_stage_truth, rule_cwes
from workflow.stages import RunContext, verification

PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "fixtures" / "sample_inventory.json"
RULE_434 = "django-upload-client-controlled-filename"   # metadata: CWE-434
RULE_78 = "django-upload-helper-os-system-command"      # metadata: CWE-78


def candidate(cid, line, rule=RULE_434, entry_point="EP-1", file="app/views.py"):
    return {"id": cid, "entry_point_id": entry_point, "rule_id": rule, "severity": "ERROR", "message": "m",
            "location": {"file": file, "start_line": line, "end_line": line}, "related": []}


def scan(*items):
    return ScanCandidates.model_validate({"candidates": list(items), "scanned_files": ["app/views.py"],
                                         "warnings": [], "scan_errors": 0, "rules_sha256": "x",
                                         "semgrep_version": "test"})


def decision(cid, outcome, start, end=None, *, file="app/views.py"):
    return {"candidate_id": cid, "outcome": outcome, "explanation": "e",
            "evidence": [] if outcome == "unresolved" else [{"file": file, "start_line": start, "end_line": end or start}],
            "unresolved_assumptions": ["x"] if outcome == "unresolved" else []}


def artifact(*decisions, observations=()):
    return VerificationArtifact.model_validate({"status": "complete", "decisions": list(decisions),
                                               "related_observations": list(observations)})


class ScopeTests(unittest.TestCase):
    def test_scope_matches_rules_and_every_ground_truth(self):
        self.assertEqual(set(rule_cwes().values()), set(SCOPE_CWES))
        for path in (STAGE1_TRUTH, STAGE2_TRUTH, STAGE3_TRUTH, STAGE4_TRUTH):
            with self.subTest(truth=str(path)):
                self.assertEqual(set(load_stage_truth(path)["scope"]["scored_cwe"]), set(SCOPE_CWES))


class ValidateTests(unittest.TestCase):
    def setUp(self):
        self.candidates = [scan(candidate("C-1", 6), candidate("C-2", 7, RULE_78)).candidates[i] for i in (0, 1)]

    def test_cwe_comes_from_the_rule_not_the_model(self):
        model_says = {**decision("C-1", "supported", 5, 7), "cwe": "CWE-79"}
        result = verification.validate(artifact(model_says, decision("C-2", "rejected", 7)), self.candidates, {})
        self.assertEqual([d.cwe for d in result.decisions], ["CWE-434", "CWE-78"])

    def test_supported_without_the_candidate_location_is_downgraded(self):
        record = {}
        result = verification.validate(artifact(decision("C-1", "supported", 1, 3),    # misses line 6
                                                decision("C-2", "supported", 7)), self.candidates, record)
        c1, c2 = result.decisions
        self.assertEqual((c1.outcome, c2.outcome), ("unresolved", "supported"))
        self.assertIn("app/views.py:6", c1.unresolved_assumptions[0])
        self.assertEqual(c1.evidence[0].start_line, 1)          # what it read is kept
        self.assertEqual(record["downgraded"], ["C-1"])

    def test_candidate_outside_the_view_must_also_cite_the_view(self):
        view = [("app/views.py", 1, 5)]                       # C-1 (line 6) and C-2 (line 7) are outside it
        record = {}
        result = verification.validate(artifact(decision("C-1", "supported", 6),        # sink only
                                                decision("C-2", "supported", 4, 7)),    # view line + sink
                                       self.candidates, record, view)
        self.assertEqual([d.outcome for d in result.decisions], ["unresolved", "supported"])
        self.assertIn("entry point's view", result.decisions[0].unresolved_assumptions[0])
        inside = verification.validate(artifact(decision("C-1", "supported", 6), decision("C-2", "rejected", 7)),
                                       self.candidates, {}, [("app/views.py", 1, 9)])   # candidate in the view
        self.assertEqual(inside.decisions[0].outcome, "supported")

    def test_location_in_another_file_does_not_count(self):
        result = verification.validate(artifact(decision("C-1", "supported", 6, file="app/urls.py"),
                                                decision("C-2", "rejected", 7)), self.candidates, {})
        self.assertEqual(result.decisions[0].outcome, "unresolved")

    def test_rejected_and_unresolved_are_left_alone(self):
        record = {}
        result = verification.validate(artifact(decision("C-1", "rejected", 1), decision("C-2", "unresolved", 0)),
                                       self.candidates, record)
        self.assertEqual([d.outcome for d in result.decisions], ["rejected", "unresolved"])
        self.assertNotIn("downgraded", record)


class TruePositiveTests(unittest.TestCase):
    def test_only_supported_decisions_are_passed_on(self):
        obs = {"cwe": "CWE-89", "description": "raw SQL", "evidence": [{"file": "a.py", "start_line": 1, "end_line": 1}]}
        verified = [artifact(decision("C-1", "supported", 6), decision("C-2", "rejected", 7),
                             decision("C-3", "unresolved", 0), observations=[obs]),
                    artifact(decision("C-4", "rejected", 9))]
        confirmed = verification.true_positives(verified)
        self.assertEqual([[d.candidate_id for d in v.decisions] for v in confirmed], [["C-1"], []])
        self.assertEqual(len(confirmed[0].related_observations), 1)
        self.assertEqual(len(verified[0].decisions), 3)          # the full ledger is untouched


class AgentTaskTests(unittest.TestCase):
    """The real bounded task with a scripted model: read, decide, then Python validates."""

    def test_task_validates_the_agent_output(self):
        repo = fake_repo()
        items = scan(candidate("C-1", 6), candidate("C-2", 7, RULE_78)).candidates
        model = ScriptedModel(responses=[
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            reply({"status": "complete", "related_observations": [], "decisions": [
                decision("C-1", "supported", 4, 6),
                decision("C-2", "supported", 4, 5),             # does not reach line 7
            ]}),
        ])
        ctx = RunContext(settings=RunSettings(vtm_dir=repo), model=model)
        result, record = verification.run_task(ctx, None, items)
        self.assertEqual(record["status"], "complete", record)
        self.assertEqual([(d.candidate_id, d.cwe, d.outcome) for d in result.decisions],
                         [("C-1", "CWE-434", "supported"), ("C-2", "CWE-78", "unresolved")])
        self.assertEqual(record["downgraded"], ["C-2"])
        self.assertEqual(record["artifact"]["decisions"][1]["outcome"], "unresolved")
        sent = json.loads(model.seen[0][-1].content)
        self.assertEqual([c["cwe"] for c in sent["candidates"]], ["CWE-434", "CWE-78"])

    def test_groups_beyond_the_task_limit_are_recorded_as_skipped(self):
        inventory = UploadInventory.model_validate_json(SAMPLE.read_text())
        items = [candidate(f"C-{n}", n, entry_point=f"EP-{n}") for n in range(1, MAX_VERIFICATION_TASKS + 3)]
        done = lambda ctx, ep, cands, extra_tools=(): (None, {"status": "failed", "candidate_ids": [c.id for c in cands]})
        with patch.object(verification, "run_task", side_effect=done), \
             patch.object(verification, "make_scan_tool", return_value=None):
            _, records = verification.run(RunContext(settings=RunSettings()), inventory, scan(*items))
        skipped = [r for r in records if r["status"] == "skipped"]
        self.assertEqual(len(records), MAX_VERIFICATION_TASKS + 2)
        self.assertEqual([r["candidate_ids"] for r in skipped], [[f"C-{MAX_VERIFICATION_TASKS + 1}"],
                                                                 [f"C-{MAX_VERIFICATION_TASKS + 2}"]])
        self.assertTrue(all(r["error"] == "task_limit" for r in skipped))


class HandoffTests(unittest.TestCase):
    def test_reporting_receives_only_true_positives(self):
        out = Path(tempfile.mkdtemp())
        inventory = UploadInventory.model_validate_json(SAMPLE.read_text())
        verified = artifact(decision("C-1", "supported", 6), decision("C-2", "rejected", 7))
        rec = lambda stage: {"stage": stage, "status": "complete", "error": None, "seconds": 0,
                             "model_invocations": 0, "tool_requests": []}
        with patch.object(run_workflow, "make_model", return_value=object()), \
             patch.object(run_workflow.discovery, "run", return_value=(inventory, rec("discovery"))), \
             patch.object(run_workflow.scan, "run", return_value=(scan(candidate("C-1", 6), candidate("C-2", 7)),
                                                                  rec("scan"))), \
             patch.object(run_workflow.verification, "run", return_value=([verified], [rec("verification")])), \
             patch.object(run_workflow.reporting, "run", return_value=(None, rec("reporting"))) as reporting_run:
            run_workflow.main(["--output-dir", str(out)])
        sent = reporting_run.call_args.args[1]
        self.assertEqual([d.candidate_id for v in sent for d in v.decisions], ["C-1"])
        folder = next(out.iterdir())
        self.assertEqual(len(json.loads((folder / "decisions.json").read_text())[0]["decisions"]), 2)
        self.assertEqual(len(json.loads((folder / "true_positives.json").read_text())[0]["decisions"]), 1)
        self.assertIn("C-2", (folder / "report.md").read_text())   # rejected decisions stay in the ledger


if __name__ == "__main__":
    unittest.main()
