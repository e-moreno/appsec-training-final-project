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

# The fake target has no taskManager/, so harness tests see the whole fake repository.
DISCOVERY = replace(STAGES["discovery"], source_paths=())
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

    def test_source_paths_limit_what_every_file_tool_sees(self):
        repo = fake_repo()
        (repo / "other").mkdir()
        (repo / "other" / "tools.py").write_text("requests.get(url)  # FILES\n")
        scoped = replace(DISCOVERY, source_paths=("app",))
        model = ScriptedModel(responses=[
            tool_calls(("ls", {"path": "/"}), ("read_file", {"file_path": "/other/tools.py"}),
                       ("read_file", {"file_path": "/manage.py"}), ("grep", {"pattern": "FILES"}),
                       ("read_file", {"file_path": "/app/views.py"})),
            reply(inventory(cite_line=5)),
        ])
        artifact, record = run_agent_stage("discovery", scoped, UploadInventory, model=model,
                                           repo_dir=repo, payload=PAYLOAD)
        results = {m.tool_call_id: str(m.content) for m in model.seen[-1] if m.type == "tool"}
        self.assertEqual(results["call-0"], "['/app/', '/scratch/', '/skills/']")  # scope + harness mounts
        self.assertIn("not found", results["call-1"])                     # outside the scope
        self.assertIn("not found", results["call-2"])                     # repo root files too
        self.assertNotIn("other/", results["call-3"])                     # grep sees only the scope
        self.assertEqual(record["status"], "complete", record)            # paths stay repo-relative
        self.assertEqual(artifact.entry_points[0].handler_evidence[0].file, "app/views.py")
        shutil.rmtree(repo)

    def test_missing_source_path_fails_before_any_model_call(self):
        for bad in ("nope", "../outside", "."):
            _, record, model = run([reply(inventory())], settings=replace(DISCOVERY, source_paths=(bad,)))
            self.assertEqual((record["error"], record["details"]), ("empty_scope", {"source_path": bad}), bad)
            self.assertEqual(record["model_invocations"], 0)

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

    def test_over_budget_turn_runs_nothing_and_gets_one_answer_turn(self):
        tight = replace(DISCOVERY, limits=StageLimits(model_calls=4, tool_calls=2, seconds=60))
        artifact, record, model = run([
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            tool_calls(("read_file", {"file_path": "/app/urls.py"}), ("grep", {"pattern": "FILES"})),
            reply(inventory(cite_line=5)),
        ], settings=tight)
        self.assertEqual(record["status"], "complete", record)
        self.assertTrue(record["budget_overrun"])
        self.assertEqual(record["model_invocations"], 3)
        self.assertEqual([t["status"] for t in record["tool_requests"]], ["ok", "rejected", "rejected"])
        self.assertEqual(record["tool_requests"][1]["error_category"], "tool_limit")
        self.assertEqual([r["file"] for r in record["reads"]], ["app/views.py"])  # nothing from the rejected batch
        self.assertEqual(len(model.offered), 2)  # the answer turn is offered no tools

    def test_over_budget_answer_still_faces_citation_checks(self):
        tight = replace(DISCOVERY, limits=StageLimits(model_calls=3, tool_calls=1, seconds=60))
        _, record, _ = run([
            tool_calls(("read_file", {"file_path": "/app/views.py"}), ("read_file", {"file_path": "/app/urls.py"})),
            reply(inventory(cite_line=5)),
        ], settings=tight)
        self.assertTrue(record["budget_overrun"])
        self.assertEqual(record["reads"], [])
        self.assertEqual(record["error"], "unsupported_reference")

    def test_empty_answer_turn_is_retried_once_with_a_user_prompt(self):
        from langchain_core.messages import AIMessage

        class Recording(ScriptedModel):
            last_messages: list = []

            def _generate(self, messages, *args, **kwargs):
                self.last_messages.append(messages[-1])
                return super()._generate(messages, *args, **kwargs)

        tight = replace(DISCOVERY, limits=StageLimits(model_calls=4, tool_calls=2, seconds=60))
        model = Recording(responses=[
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            tool_calls(("read_file", {"file_path": "/app/urls.py"}), ("grep", {"pattern": "FILES"})),
            AIMessage(content="", response_metadata={"finish_reason": "stop"}),   # reasoning only, no text
            reply(inventory(cite_line=5)),
        ])
        _, record = run_agent_stage("discovery", tight, UploadInventory, model=model,
                                    repo_dir=fake_repo(), payload=PAYLOAD)
        self.assertEqual(record["status"], "complete", record)
        self.assertEqual((record["model_invocations"], record["empty_answer_retries"]), (4, 1))
        self.assertEqual(model.last_messages[-1].type, "human")
        self.assertIn("evidence window is closed", model.last_messages[-1].content)
        self.assertEqual(record["turn_usage"][-1]["finish_reason"], "stop")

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

    def test_each_tool_turn_is_told_its_remaining_budget(self):
        class Recording(ScriptedModel):
            systems: list = []

            def _generate(self, messages, *args, **kwargs):
                self.systems.append(messages[0].content)
                return super()._generate(messages, *args, **kwargs)

        tight = replace(DISCOVERY, limits=StageLimits(model_calls=3, tool_calls=5, seconds=60))
        model = Recording(responses=[
            tool_calls(("read_file", {"file_path": "/app/views.py"}), ("read_file", {"file_path": "/app/urls.py"})),
            reply(inventory(cite_line=5)),
        ])
        _, record = run_agent_stage("discovery", tight, UploadInventory, model=model,
                                    repo_dir=fake_repo(), payload=PAYLOAD)
        self.assertEqual(record["status"], "complete", record)
        self.assertIn("5 tool calls left, 1 turn(s) with tools after this one", model.systems[0])
        self.assertIn("3 tool calls left, 0 turn(s) with tools after this one", model.systems[1])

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
