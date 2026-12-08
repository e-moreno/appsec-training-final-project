"""Stage 1 tests: the discovery prompt and payload, and the upload-discovery-sweep recall check.

The recall-check tests need no Semgrep. The rule tests and live sweep are skipped when `semgrep` is
not installed (and, for the live sweep, when ../vtm or $VTM_DIR is missing).
"""

import importlib.util
import json
import shutil
import unittest
import unittest.mock
from dataclasses import replace
from pathlib import Path

import tests.helpers  # noqa: F401  (course on sys.path)
from tests.helpers import ScriptedModel, fake_repo, inventory, reply, tool_calls
from workflow.config import STAGES, RunSettings
from workflow.contracts import UploadInventory
from workflow.harness import load_prompt
from workflow.stages import RunContext
from workflow.stages import discovery

PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "fixtures" / "sample_inventory.json"
SWEEP_DIR = PROJECT / "skills" / "upload-discovery-sweep"
SEMGREP = shutil.which("semgrep") is not None
VTM = RunSettings().vtm_dir

spec = importlib.util.spec_from_file_location("sweep", SWEEP_DIR / "scripts" / "sweep.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)


def site(path, line, rule="upload-entry-request-files", group="entry"):
    return {"fingerprint": f"{path}:{line}", "rule": rule, "group": group, "kind": "x", "path": path,
            "line": line, "code": ""}


class PromptTests(unittest.TestCase):
    def test_prompt_drops_owner_notes_and_names_no_target_files(self):
        text = load_prompt(STAGES["discovery"], UploadInventory)
        self.assertNotIn("<!--", text)
        self.assertNotIn("Ported from", text)
        for specific in ("taskManager", "store_uploaded", "mcp_server", "chat.js", "register.html"):
            self.assertNotIn(specific, text)
        for prefix in ("outside URLconf:", "unrouted:", "orphan:", "ruled out:", "unchecked:", "not searched:"):
            self.assertIn(prefix, text)

    def test_stage_runs_and_sends_the_configured_budget(self):
        sent = {}
        original = discovery.run_agent_stage

        def capture(*args, **kwargs):
            sent.update(kwargs["payload"])
            return original(*args, **kwargs)

        model = ScriptedModel(responses=[
            tool_calls(("read_file", {"file_path": "/app/views.py"})),
            reply(inventory(cite_line=5)),
        ])
        ctx = RunContext(settings=RunSettings(vtm_dir=fake_repo()), model=model)
        scoped = replace(discovery.SETTINGS, source_paths=("app",))  # the fake target has no taskManager/
        with unittest.mock.patch.object(discovery, "run_agent_stage", capture), \
                unittest.mock.patch.object(discovery, "SETTINGS", scoped):
            artifact, record = discovery.run(ctx)
        self.assertEqual(record["status"], "complete", record)
        self.assertEqual(sent["scope"], ["app/"])
        limits = STAGES["discovery"].limits
        self.assertEqual((sent["budget"]["tool_calls"], sent["budget"]["model_turns"]),
                         (limits.tool_calls, limits.model_calls))
        self.assertEqual(sent["root_urlconf"], ctx.settings.root_urlconf)

    def test_discovery_sees_only_taskmanager(self):
        self.assertEqual(STAGES["discovery"].source_paths, ("taskManager",))
        self.assertTrue(all(not s.source_paths for name, s in STAGES.items() if name != "discovery"))


class RecallCheckTests(unittest.TestCase):
    def setUp(self):
        self.inventory = json.loads(SAMPLE.read_text())

    def test_hits_inside_cited_ranges_are_accounted(self):
        ref = self.inventory["entry_points"][0]["handler_evidence"][0]
        result = sweep.recall_check([site(ref["file"], ref["start_line"])], self.inventory)
        self.assertEqual((result["accounted"], result["unaccounted"]), (1, []))

    def test_missing_information_path_line_counts(self):
        self.inventory["missing_information"].append("outside URLconf: tools/x.py:10-12 fetches a URL")
        hits = [site("tools/x.py", 11, "upload-indirect-url-fetch", "indirect"), site("tools/x.py", 20)]
        result = sweep.recall_check(hits, self.inventory)
        self.assertEqual([s["line"] for s in result["unaccounted"]], [20])

    def test_file_fields_in_listed_form_modules_count(self):
        result = sweep.recall_check([site("taskManager/forms.py", 999, "upload-entry-file-field")], self.inventory)
        self.assertEqual(result["unaccounted"], [])

    def test_client_side_hits_are_listed_apart_and_sinks_ignored(self):
        hits = [site("app/templates/a.html", 3, "upload-entry-template-form"),
                site("app/misc.py", 3, "upload-sink-file-write", "sink")]
        result = sweep.recall_check(hits, self.inventory)
        self.assertEqual((result["relevant_hits"], len(result["client_side"])), (0, 1))


@unittest.skipUnless(SEMGREP, "needs Semgrep")
class RuleTests(unittest.TestCase):
    def test_rule_pack_passes_its_tests(self):
        ok, output = sweep.test_rules()
        self.assertTrue(ok, output)

    @unittest.skipUnless((VTM / "manage.py").is_file(), "needs VTM")
    def test_sample_inventory_accounts_for_every_routed_python_hit(self):
        raw = sweep.scan(VTM)
        self.assertFalse(raw.get("errors"))
        result = sweep.recall_check(sweep.build_sites(VTM, raw), json.loads(SAMPLE.read_text()))
        missed = {s["path"] for s in result["unaccounted"]}
        self.assertTrue(missed <= {"mcp_server/tools.py"}, missed)


if __name__ == "__main__":
    unittest.main()
