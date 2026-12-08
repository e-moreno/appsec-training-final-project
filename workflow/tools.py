"""Custom tool: scan_uploads. Owner: e-moreno (stage 2).

All Semgrep calls live in the semgrep-upload-scan skill (skills/semgrep-upload-scan/scripts/
scan_uploads.py). This module loads that script once and exposes it two ways:

* `scanner()` for stage 2 (deterministic, Python-driven), and
* `make_scan_tool()` for the verification agent.

Python decides everything except which files to scan (design §6): fixed rules, targets inside the
target repository, existing .py files only, at most 6 files per agent call, no shell, a timeout and
--metrics=off. A rejected call returns a structured error the agent can read; it is not executed.
"""

import importlib.util
import json
from functools import cache
from pathlib import Path

from langchain_core.tools import tool

from .config import PROJECT_DIR

SKILL_DIR = PROJECT_DIR / "skills" / "semgrep-upload-scan"
SCRIPT = SKILL_DIR / "scripts" / "scan_uploads.py"
RESULT_CHAR_LIMIT = 6000


@cache
def scanner():
    """The skill's scan_uploads.py as a module (scan_inventory, scan_paths, ScanError, ...)."""
    spec = importlib.util.spec_from_file_location("semgrep_upload_scan", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_scan_tool(repo_dir: Path):
    """The LangChain tool given to the verification agent."""
    module = scanner()

    @tool("scan_uploads")
    def scan_uploads(paths: list[str]) -> str:
        """Run the project's file-upload Semgrep rules on up to 6 Python files of the target repository.
        Pass paths relative to the repository root, e.g. ["taskManager/views.py", "taskManager/misc.py"].
        Findings are leads to check against the source, not evidence on their own."""
        try:
            result = module.scan_paths(paths, repo_dir)
        except module.ScanError as exc:
            return json.dumps({"status": "rejected", "error_category": exc.category, "detail": exc.detail})
        text = json.dumps({"status": "ok", **result})
        if len(text) > RESULT_CHAR_LIMIT:
            kept = result["findings"][:20]
            text = json.dumps({"status": "ok", **result, "findings": kept, "truncated": True})
        return text

    return scan_uploads
