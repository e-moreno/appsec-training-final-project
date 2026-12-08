"""Stage 4 only: tool scope, real bounded agent, report gates and Markdown."""

import unittest

from tests.helpers import ScriptedModel, reply, tool_calls
from workflow.config import RunSettings
from workflow.contracts import Report, VerificationArtifact
from workflow.reporting_tool import create_decision_tool
from workflow.stages import RunContext, reporting

REF = {"file": "taskManager/views.py", "start_line": 282, "end_line": 284}


def verifications():
    return [VerificationArtifact.model_validate({
        "status": "complete",
        "decisions": [
            {"candidate_id": "C-1", "outcome": "supported", "explanation": "No type restriction on this upload path.",
             "evidence": [REF], "unresolved_assumptions": []},
            {"candidate_id": "C-2", "outcome": "rejected", "explanation": "The check blocks this case.",
             "evidence": [REF], "unresolved_assumptions": []},
            {"candidate_id": "C-3", "outcome": "unresolved", "explanation": "Serving behavior is unknown.",
             "evidence": [], "unresolved_assumptions": ["Deployment configuration unavailable"]},
        ],
        "related_observations": [],
    })]


def report_data():
    return {
        "status": "complete", "summary": "A narrow static review found one supported upload issue.",
        "findings": [{
            "id": "F-1", "decision_ids": ["C-1"], "title": "Missing upload type restriction",
            "cwe": "CWE-434", "severity": "medium", "endpoint": "/taskManager/upload/",
            "evidence": [REF], "prerequisites": "An authenticated account with upload access.",
            "impact": "Unwanted content can be stored; executable serving is not established.",
            "remediation": "Validate allowed types and store uploads outside executable paths.",
        }],
        "limitations": ["Static review only; deployment was not tested."],
    }


class ReportingTests(unittest.TestCase):
    def test_tool_returns_only_requested_snapshot_records(self):
        accessed = set()
        tool = create_decision_tool(verifications(), accessed)
        result = tool.invoke({"candidate_ids": ["C-1", "C-3"]})
        self.assertEqual(result["status"], "ok")
        self.assertEqual([d["candidate_id"] for d in result["decisions"]], ["C-1", "C-3"])
        self.assertEqual(accessed, {"C-1", "C-3"})

    def test_tool_rejects_unknown_duplicate_empty_and_excess_ids(self):
        for requested in (["../settings.py"], ["C-1", "C-1"], [], ["C-1"] * 65):
            with self.subTest(requested=requested):
                accessed = set()
                tool = create_decision_tool(verifications(), accessed)
                self.assertEqual(tool.invoke({"candidate_ids": requested})["status"], "error")
                self.assertFalse(accessed)

    def test_tool_enforces_size_and_rejects_duplicate_verification_ids(self):
        records = verifications()
        records[0].decisions[0].explanation = "x" * (65 * 1024)
        accessed = set()
        tool = create_decision_tool(records, accessed)
        self.assertEqual(tool.invoke({"candidate_ids": ["C-1"]})["status"], "error")
        self.assertFalse(accessed)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            create_decision_tool(records + records, set())

    def test_missing_duplicate_rejected_and_invented_evidence_are_rejected(self):
        good = report_data()
        report = Report.model_validate(good)
        self.assertEqual(reporting.check_report(report, verifications()), [])
        omitted = report.model_copy(update={"findings": []})
        self.assertTrue(reporting.check_report(omitted, verifications()))
        repeated = report.model_copy(update={"findings": report.findings * 2})
        self.assertTrue(reporting.check_report(repeated, verifications()))
        rejected = report.model_copy(update={"findings": [
            report.findings[0].model_copy(update={"decision_ids": ["C-2"]}),
        ]})
        self.assertTrue(reporting.check_report(rejected, verifications()))
        invented = report.model_copy(update={"findings": [
            report.findings[0].model_copy(update={"evidence": [
                report.findings[0].evidence[0].model_copy(update={"start_line": 1}),
            ]}),
        ]})
        self.assertTrue(reporting.check_report(invented, verifications()))
        out_of_scope = report.model_copy(update={"findings": [
            report.findings[0].model_copy(update={"cwe": "CWE-79"}),
        ]})
        self.assertTrue(reporting.check_report(out_of_scope, verifications()))

    def test_finding_must_keep_the_cwe_stage_3_set_on_its_decision(self):
        report = Report.model_validate(report_data())   # F-1 is CWE-434, based on C-1
        tagged = [v.model_copy(update={"decisions": [d.model_copy(update={"cwe": "CWE-78"}) for d in v.decisions]})
                  for v in verifications()]
        problems = reporting.check_report(report, tagged)
        self.assertTrue(any("differs from its decisions' CWE" in p for p in problems), problems)
        relabelled = report.model_copy(update={"findings": [report.findings[0].model_copy(update={"cwe": "CWE-78"})]})
        self.assertEqual(reporting.check_report(relabelled, tagged), [])
        for cwe in ("CWE-22", "CWE-862", "CWE-918"):        # every in-scope CWE is a valid finding
            with self.subTest(cwe=cwe):
                retagged = [v.model_copy(update={"decisions": [d.model_copy(update={"cwe": cwe}) for d in v.decisions]})
                            for v in verifications()]
                finding = report.findings[0].model_copy(update={"cwe": cwe})
                self.assertEqual(reporting.check_report(report.model_copy(update={"findings": [finding]}), retagged), [])

    def test_actual_agent_reads_tool_and_returns_valid_report(self):
        model = ScriptedModel(responses=[
            tool_calls(("get_verified_decisions", {"candidate_ids": ["C-1", "C-2", "C-3"]})),
            reply(report_data()),
        ])
        report, record = reporting.run(RunContext(RunSettings(), model=model), verifications(), [])
        self.assertIsNotNone(report, record)
        self.assertEqual(record["status"], "complete")
        self.assertEqual(record["model_invocations"], 2)
        self.assertEqual(len(record["tool_requests"]), 1)
        self.assertEqual(model.offered, [["get_verified_decisions"]])

    def test_agent_cannot_skip_tool_or_use_filesystem(self):
        model = ScriptedModel(responses=[reply(report_data())])
        report, record = reporting.run(RunContext(RunSettings(), model=model), verifications(), [])
        self.assertIsNone(report)
        self.assertEqual(record["error"], "unsupported_finding")
        self.assertIsNone(record["artifact"])
        model = ScriptedModel(responses=[tool_calls(("read_file", {"file_path": "/etc/passwd"}))])
        report, record = reporting.run(RunContext(RunSettings(), model=model), verifications(), [])
        self.assertIsNone(report)
        self.assertEqual(record["error"], "unauthorized_tool")

    def test_markdown_preserves_details_uncertainty_and_rejected_decisions(self):
        text = reporting.render_markdown(Report.model_validate(report_data()), verifications())
        for expected in (
            "Executive summary", "Supported findings", "Prerequisites", "Potential impact", "Remediation",
            "Verification decision ledger", "C-2", "rejected", "C-3", "unresolved",
            "Deployment configuration unavailable", "record.json",
        ):
            self.assertIn(expected, text)
        fallback = reporting.render_markdown(None, verifications())
        self.assertIn("FALLBACK", fallback)
        self.assertIn("C-1", fallback)
        self.assertIn("C-3", fallback)

    def test_empty_supported_set_is_not_a_safety_claim(self):
        data = report_data()
        data["findings"] = []
        model = ScriptedModel(responses=[reply(data)])
        report, record = reporting.run(RunContext(RunSettings(), model=model), [], [])
        self.assertIsNotNone(report, record)
        self.assertIn("not a declaration", reporting.render_markdown(report, []))


if __name__ == "__main__":
    unittest.main()
