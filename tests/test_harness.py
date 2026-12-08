"""Offline tests for the bounded DeepAgents harness. Run: python -m unittest discover -s tests -t ."""

import unittest
from dataclasses import replace

from tests.helpers import ScriptedModel, fake_repo, inventory, reply, tool_calls
from workflow.config import STAGES, StageLimits
from workflow.contracts import UploadInventory
import shutil
import tempfile
from pathlib import Path

from workflow.harness import run_agent_stage

DISCOVERY = STAGES["discovery"]
PAYLOAD = {"assignment": "test"}


def run(responses, settings=DISCOVERY):
    model = ScriptedModel(responses=responses)
    artifact, record = run_agent_stage("discovery", settings, UploadInventory, model=model,
                                       repo_dir=fake_repo(), payload=PAYLOAD)
    return artifact, record, model


class HarnessTests(unittest.TestCase):
    def test_files_that_list_the_answers_are_hidden_from_every_file_tool(self):
        repo = fake_repo()
        (repo / "AGENTS.md").write_text("| Command injection | misc.py | ANSWER |\n")
        (repo / "mcp_server").mkdir()
        (repo / "mcp_server" / "expected_verdicts.json").write_text('{"ANSWER": true}\n')
        (repo / "mcp_server" / "server.py").write_text("# kept\n")
        before = set(Path(tempfile.gettempdir()).glob("workflow-source-*"))
        model = ScriptedModel(responses=[
            tool_calls(("ls", {"path": "/"}), ("ls", {"path": "/mcp_server"}),
                       ("read_file", {"file_path": "/AGENTS.md"}), ("grep", {"pattern": "ANSWER"}),
                       ("glob", {"pattern": "**/*.json"})),
            reply(inventory(cite_line=5)),
        ])
        run_agent_stage("discovery", DISCOVERY, UploadInventory, model=model, repo_dir=repo, payload=PAYLOAD)
        results = {m.tool_call_id: str(m.content) for m in model.seen[-1] if m.type == "tool"}
        self.assertNotIn("AGENTS.md", results["call-0"])                 # ls /
        self.assertIn("manage.py", results["call-0"])                    # the rest is still visible
        self.assertEqual(results["call-1"], "['/mcp_server/server.py']")  # ls /mcp_server
        self.assertIn("not found", results["call-2"])                    # read_file /AGENTS.md
        self.assertEqual(results["call-3"], "No matches found")           # grep ANSWER
        self.assertEqual(results["call-4"], "No files found")             # glob **/*.json
        self.assertTrue((repo / "AGENTS.md").is_file())  # the target itself is untouched
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("workflow-source-*")), before)  # copy removed
        shutil.rmtree(repo)

    def test_read_then_valid_answer_completes_and_records_the_read(self):
        artifact, record, model = run([
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            reply(inventory(cite_line=5)),
        ])
        self.assertEqual(record["status"], "complete", record)
        self.assertEqual(artifact.entry_points[0].id, "EP-1")
        self.assertEqual(record["reads"], [{"file": "app/views.py", "start_line": 1, "end_line": 7}])
        self.assertEqual(record["model_invocations"], 2)
        self.assertIn('"EP-1"', record["final_message"])
        # Only the stage's file tools are offered: no write_file, execute or task tools.
        self.assertTrue(set(model.offered[0]) <= {"ls", "read_file", "glob", "grep"}, model.offered[0])

    def test_citation_outside_the_lines_read_is_rejected(self):
        _, record, _ = run([
            tool_calls(("read_file", {"file_path": "/app/views.py", "offset": 0, "limit": 2})),
            reply(inventory(cite_line=5)),
        ])
        self.assertEqual(record["error"], "unsupported_reference")
        self.assertEqual(record["details"]["not_read"][0]["start_line"], 5)

    def test_answer_without_any_read_is_rejected(self):
        _, record, _ = run([reply(inventory())])
        self.assertEqual(record["error"], "unsupported_reference")

    def test_unoffered_tool_stops_the_stage(self):
        _, record, _ = run([tool_calls(("write_file", {"file_path": "/x.py", "content": "x"}))])
        self.assertEqual(record["error"], "unauthorized_tool")
        self.assertEqual(record["tool_requests"][0]["status"], "rejected")

    def test_tool_budget_is_enforced_before_any_call_runs(self):
        tight = replace(DISCOVERY, limits=StageLimits(model_calls=3, tool_calls=1, seconds=60))
        _, record, _ = run([tool_calls(("read_file", {"file_path": "/app/views.py"}),
                                       ("read_file", {"file_path": "/app/urls.py"}))], settings=tight)
        self.assertEqual(record["error"], "tool_limit")
        self.assertEqual(record["reads"], [])

    def test_last_model_turn_gets_no_tools(self):
        tight = replace(DISCOVERY, limits=StageLimits(model_calls=2, tool_calls=8, seconds=60))
        _, record, model = run([
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            reply(inventory()),
        ], settings=tight)
        self.assertEqual(record["status"], "complete", record)
        # The last turn is offered no tools (LangChain then skips bind_tools entirely).
        self.assertEqual(len(model.offered), 1)
        self.assertNotEqual(model.offered[0], [])

    def test_incomplete_status_and_invalid_json_are_distinct_failures(self):
        _, record, _ = run([reply({**inventory(), "status": "incomplete"})])
        self.assertEqual(record["error"], "incomplete_stage")
        _, record, _ = run([reply({"status": "complete"})])
        self.assertEqual(record["error"], "invalid_output")
        self.assertTrue(record["final_message"])  # the raw text is kept for diagnosis

    def test_reading_outside_the_repository_returns_no_source(self):
        _, record, _ = run([
            tool_calls(("read_file", {"file_path": "/../../etc/passwd"})),
            reply(inventory()),
        ])
        self.assertEqual(record["reads"], [])
        self.assertEqual(record["error"], "unsupported_reference")


if __name__ == "__main__":
    unittest.main()
