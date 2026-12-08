"""Stage 2 tests: lenient inventory parsing, scope enforcement, and real Semgrep runs on VTM.

Parsing and scope tests run anywhere. Tests marked "needs Semgrep and VTM" are skipped when
`semgrep` is not installed or ../vtm (or $VTM_DIR) is missing.
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (course on sys.path)
from workflow.config import RunSettings
from workflow.contracts import ScanCandidates, UploadInventory
from workflow.stages import RunContext
from workflow.stages import scan as scan_stage
from workflow.tools import make_scan_tool, scanner

PROJECT = Path(__file__).resolve().parents[1]
SAMPLE = PROJECT / "fixtures" / "sample_inventory.json"
VTM = RunSettings().vtm_dir
LIVE = shutil.which("semgrep") is not None and (VTM / "manage.py").is_file()
S = scanner()


def make_repo():
    repo = Path(tempfile.mkdtemp(prefix="scope-repo-"))
    (repo / "app").mkdir()
    (repo / "app" / "views.py").write_text(
        "def upload(request):\n    return store_file(request.FILES['f'].name, request.FILES['f'])\n\n\n"
        "class UploadView:\n    def post(self, request):\n        return None\n")
    (repo / "app" / "misc.py").write_text("import os\n\n\ndef store_file(name, f):\n    return os.path.join('/m', name)\n")
    (repo / "app" / "forms.py").write_text("class UploadForm:\n    file = None\n")
    (repo / "app" / "settings.py").write_text("MEDIA_ROOT = '/m'\n")
    (repo / "app" / "urls.py").write_text("urlpatterns = []\n")
    (repo / "README.md").write_text("not python\n")
    outside = Path(tempfile.mkdtemp()) / "secret.py"
    outside.write_text("x = 1\n")
    os.symlink(outside, repo / "app" / "link.py")
    return repo


class ParseInventoryTests(unittest.TestCase):
    def test_accepts_dicts_models_files_and_text_around_json(self):
        data = json.loads(SAMPLE.read_text())
        self.assertEqual(S.parse_inventory(data), data)
        self.assertEqual(S.parse_inventory(UploadInventory.model_validate(data))["entry_points"][0]["id"], "EP-1")
        self.assertEqual(S.parse_inventory(SAMPLE)["status"], "complete")
        fenced = "Here is the inventory:\n```json\n" + json.dumps(data) + "\n```\nDone."
        self.assertEqual(S.parse_inventory(fenced)["status"], "complete")
        self.assertEqual(S.parse_inventory("prose " + json.dumps(data) + " prose")["status"], "complete")

    def test_rejects_output_with_no_json_object(self):
        for text in ("I could not finish.", "[1, 2]", ""):
            with self.subTest(text=text), self.assertRaises(S.ScanError) as error:
                S.parse_inventory(text)
            self.assertEqual(error.exception.category, "invalid_inventory")


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.repo = make_repo()

    def scope(self, inventory):
        return S.build_scope(inventory, self.repo)

    def test_messy_references_resolve_to_files_and_definitions(self):
        scope = self.scope({
            "status": "incomplete",
            "entry_points": [{
                "id": "EP-1",
                "handler_evidence": ["/app/views.py:1-2", {"path": "app\\views.py", "line": 1}],
                "view": "app.views.upload",
                "storage_helpers": ["misc.store_file"],           # partial dotted name
                "forms": ["UploadForm"],                          # bare name
                "route_evidence": [{"file": "./app/urls.py", "start_line": 1, "end_line": 1}],
            }, {
                "id": "EP-2", "view": "app.views.UploadView.post",
                "handler_evidence": [{"file": str(self.repo / "app" / "views.py"), "start_line": 9, "end_line": 5}],
            }],
            "settings": [{"description": "media", "source": {"file": "app/settings.py", "start_line": 1, "end_line": 1}}],
        })
        self.assertEqual(scope["files"], ["app/views.py", "app/misc.py", "app/forms.py", "app/settings.py", "app/urls.py"])
        ep1, ep2 = scope["entry_points"]
        self.assertIn({"file": "app/misc.py", "start_line": 4, "end_line": 5}, ep1["helpers"])
        self.assertIn({"file": "app/forms.py", "start_line": 1, "end_line": 2}, ep1["forms"])
        self.assertIn({"file": "app/views.py", "start_line": 6, "end_line": 7}, ep2["views"])  # Class.method
        self.assertIn({"file": "app/views.py", "start_line": 5, "end_line": 9}, ep2["views"])  # reversed range fixed
        self.assertTrue(any("status is 'incomplete'" in w for w in scope["warnings"]))

    def test_unusable_references_become_warnings_not_failures(self):
        scope = self.scope({"entry_points": [
            {"id": "EP-1", "handler_evidence": ["../../etc/passwd", "/etc/hosts", "README.md", "app/missing.py",
                                                 "app/link.py", 42],
             "storage_helpers": ["nowhere.at_all"], "view": "app.views.upload"},
            "not an object",
            {"id": "EP-1", "view": "app.views.upload"},            # duplicate id
            {"view": "app.views.upload"},                          # missing id
        ]})
        self.assertEqual(scope["files"], ["app/views.py"])
        self.assertEqual([ep["id"] for ep in scope["entry_points"]], ["EP-1", "EP-3", "EP-4"])
        warnings = "\n".join(scope["warnings"])
        for expected in ("outside the repository", "not a .py file", "file not found", "no definition found",
                         "not an object", "invalid or duplicated"):
            self.assertIn(expected, warnings)
        self.assertNotIn("link.py", " ".join(scope["files"]))  # symlink out of the repo is not followed

    def test_empty_or_odd_inventories_do_not_crash(self):
        for inventory in ({}, {"entry_points": None}, {"entry_points": {"id": "EP-1", "view": "app.views.upload"}},
                          {"entry_points": [], "settings": "app/settings.py"}):
            with self.subTest(inventory=inventory):
                self.assertIsInstance(self.scope(inventory)["files"], list)

    def test_scope_is_capped(self):
        scope = S.build_scope({"entry_points": [{"id": "EP-1", "handler_evidence": [
            "app/views.py", "app/misc.py", "app/forms.py", "app/settings.py"]}]}, self.repo, max_files=2)
        self.assertEqual(len(scope["files"]), 2)
        self.assertTrue(any("truncated" in w for w in scope["warnings"]))


class ToolScopeTests(unittest.TestCase):
    """The agent tool rejects the whole call before Semgrep runs."""

    def setUp(self):
        self.repo = make_repo()
        self.tool = make_scan_tool(self.repo)

    def rejected(self, paths):
        result = json.loads(self.tool.invoke({"paths": paths}))
        self.assertEqual(result["status"], "rejected", result)
        return result["error_category"]

    def test_out_of_scope_and_over_budget_calls_are_rejected(self):
        self.assertEqual(self.rejected(["../outside.py"]), "outside_scope")
        self.assertEqual(self.rejected(["/etc/hosts"]), "outside_scope")
        self.assertEqual(self.rejected(["app/link.py"]), "outside_scope")
        self.assertEqual(self.rejected(["README.md"]), "not_python")
        self.assertEqual(self.rejected(["app/missing.py"]), "not_found")
        self.assertEqual(self.rejected(["app/views.py"] * 7), "tool_limit")
        self.assertEqual(self.rejected([]), "empty_scope")


@unittest.skipUnless(LIVE, "needs Semgrep and VTM")
class LiveScanTests(unittest.TestCase):
    def test_stage_scans_only_reported_files_and_attributes_findings(self):
        ctx = RunContext(settings=RunSettings())
        artifact, record = scan_stage.run(ctx, json.loads(SAMPLE.read_text()))
        self.assertEqual(record["status"], "complete", record)
        self.assertIn("8/8", record["rule_tests"])
        self.assertIsInstance(artifact, ScanCandidates)
        self.assertNotIn("taskManager/models.py", artifact.scanned_files)
        found = {(c.entry_point_id, c.rule_id, c.location.file, c.location.start_line) for c in artifact.candidates}
        expected = {
            ("EP-1", "django-filefield-without-validators", "taskManager/forms.py", 68),
            ("EP-1", "django-upload-helper-path-traversal", "taskManager/misc.py", 21),
            ("EP-1", "django-upload-helper-unsanitized-name", "taskManager/misc.py", 21),
            ("EP-1", "django-upload-helper-os-system-command", "taskManager/misc.py", 24),
            ("EP-1", "django-upload-url-ssrf", "taskManager/views.py", 269),
            ("EP-1", "django-upload-client-controlled-filename", "taskManager/views.py", 282),
            ("EP-2", "django-filefield-without-validators", "taskManager/forms.py", 68),
            ("EP-2", "django-upload-helper-path-traversal", "taskManager/misc.py", 60),
            ("EP-2", "django-upload-helper-unsanitized-name", "taskManager/misc.py", 60),
            ("EP-3", "django-filefield-without-validators", "taskManager/forms.py", 85),
            ("EP-3", "django-upload-helper-path-traversal", "taskManager/misc.py", 41),
            ("EP-3", "django-upload-helper-unsanitized-name", "taskManager/misc.py", 41),
            ("EP-3", "django-upload-helper-os-system-command", "taskManager/misc.py", 44),
            ("EP-3", "django-upload-client-controlled-filename", "taskManager/views.py", 821),
            (None, "django-media-served-from-app-origin", "taskManager/urls.py", 41),
            (None, "django-media-served-without-auth", "taskManager/urls.py", 41),
        }
        self.assertEqual(found, expected)
        receipt = next(c for c in artifact.candidates if c.location.start_line == 282)
        self.assertEqual([r.start_line for r in receipt.related], [21])

    def test_stage_accepts_raw_model_text(self):
        text = "Inventory follows.\n```json\n" + SAMPLE.read_text() + "\n```"
        artifact, record = scan_stage.run(RunContext(settings=RunSettings()), text, check_rules=False)
        self.assertEqual(record["status"], "complete", record)
        self.assertEqual(len(artifact.candidates), 16)

    def test_tool_scans_requested_files(self):
        result = json.loads(make_scan_tool(VTM).invoke({"paths": ["taskManager/misc.py"]}))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(sorted(f["location"]["start_line"] for f in result["findings"]), [21, 21, 24, 41, 41, 44, 60, 60])


if __name__ == "__main__":
    unittest.main()
