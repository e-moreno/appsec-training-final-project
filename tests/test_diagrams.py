"""The presentation diagrams must state the limits, tools and skills the code actually enforces.

If a limit changes in workflow/config.py or the semgrep-upload-scan script, update docs/diagrams/*.mmd
and re-export the images (see docs/diagrams/README.md).
"""

import re
import unittest
from pathlib import Path

import tests.helpers  # noqa: F401  (course on sys.path)
from workflow.config import FILE_TOOLS, HIDDEN_FROM_AGENTS, MAX_VERIFICATION_TASKS, STAGES
from workflow.tools import SKILL_DIR, scanner

DIAGRAMS = Path(__file__).resolve().parents[1] / "docs" / "diagrams"
PIPELINE = (DIAGRAMS / "pipeline.mmd").read_text(encoding="utf-8")
BOUNDARY = (DIAGRAMS / "boundary.mmd").read_text(encoding="utf-8")


def stage_box(name):
    """The label of one stage's node in pipeline.mmd."""
    titles = {"discovery": "1 · Discovery", "scan": "2 · Semgrep scan",
              "verification": "3 · Verification", "reporting": "4 · Reporting"}
    match = re.search(r'\w+\["<b>' + re.escape(titles[name]) + r'</b>(.*?)"\]', PIPELINE)
    assert match, f"no node for {name}"
    return match.group(1).replace("<br/>", " ")


def fmt(value):
    return f"{value:g}"


class PipelineDiagramTests(unittest.TestCase):
    def test_limits_match_config(self):
        for name, settings in STAGES.items():
            box, limits = stage_box(name), settings.limits
            with self.subTest(stage=name):
                self.assertIn(f"{fmt(limits.seconds)} s", box)
                if limits.model_calls:
                    self.assertIn(f"{limits.model_calls} model calls", box)
                if limits.tool_calls and name != "scan":   # scan's tool budget is internal
                    self.assertIn(f"{limits.tool_calls} tool call", box)  # "1 tool call" or "30 tool calls"

    def test_source_folders_match_config(self):
        for name, settings in STAGES.items():
            for folder in settings.source_paths:
                with self.subTest(stage=name, folder=folder):
                    self.assertIn(f"sees only {folder}/", stage_box(name))
                    self.assertIn(f"{name}: only {folder}/", BOUNDARY)

    def test_skills_and_tools_match_config(self):
        for name, settings in STAGES.items():
            box = stage_box(name)
            with self.subTest(stage=name):
                for skill in settings.skills:
                    self.assertIn(skill, box)
                if set(settings.tools) == set(FILE_TOOLS):
                    self.assertIn(", ".join(FILE_TOOLS), box)
                for tool in set(settings.tools) - set(FILE_TOOLS):
                    self.assertIn(tool, box)

    def test_scan_numbers_match_the_skill(self):
        rules = (SKILL_DIR / "rules" / "django-unrestricted-upload.yaml").read_text(encoding="utf-8")
        box = stage_box("scan")
        self.assertIn(f"{len(re.findall(r'^  - id:', rules, re.MULTILINE))} rules: ", box)
        cwes = sorted({int(n) for n in re.findall(r'cwe:\s*"CWE-(\d+)', rules)}, key=lambda n: (n != 434, n))
        listed = re.search(r"rules: (CWE-[\d, ]+)", box).group(1)
        self.assertEqual(sorted(int(n) for n in re.findall(r"\d+", listed)), sorted(cwes))
        self.assertIn(f"(≤{scanner().STAGE_MAX_FILES})", box)
        self.assertIn(f"(≤{MAX_VERIFICATION_TASKS})", stage_box("verification"))


class BoundaryDiagramTests(unittest.TestCase):
    def test_hidden_files_and_tool_limits_match_the_code(self):
        for name in HIDDEN_FROM_AGENTS:
            self.assertIn(name, BOUNDARY)
        module = scanner()
        self.assertIn(f"≤{module.TOOL_MAX_FILES} .py files", BOUNDARY)
        self.assertIn(f"{module.TIMEOUT_SECONDS} s", BOUNDARY)
        for tool in FILE_TOOLS:
            self.assertIn(tool, BOUNDARY)
        from workflow import reporting_tool
        self.assertIn(f"≤{reporting_tool.MAX_DECISIONS} IDs · {reporting_tool.MAX_RESULT_BYTES // 1024} KiB", BOUNDARY)


if __name__ == "__main__":
    unittest.main()
