#!/usr/bin/env python3
"""Run the file-upload Semgrep rules on the files a discovery inventory reports.

Every Semgrep call in the workflow goes through this script (stage 2 and the verification agent's
scan_uploads tool). It uses only the standard library, so it also runs on its own:

    python scan_uploads.py --repo ../vtm --inventory inventory.json        # stage 2 scan
    python scan_uploads.py --repo ../vtm --paths taskManager/views.py      # direct, max 6 files
    python scan_uploads.py --test                                          # rule tests

Inventory input is parsed leniently, because it comes from a model:
  * a dict, a Pydantic model, a JSON file, or text containing JSON (fenced or with prose around it);
  * file references as {"file"|"path"|"artifact", "start_line"|"start"|"line", "end_line"|"end"}
    objects, or strings like "views.py", "/taskManager/views.py", "./x.py", "x.py:12", "x.py:12-30",
    Windows separators, or absolute paths inside the repository;
  * code references as dotted names ("taskManager.misc.store_uploaded_file", "misc.store_uploaded_file",
    "taskManager.views.UploadView.post"), bare names ("store_uploaded_file"), or file references;
  * missing or malformed fields, duplicate entry points, an "incomplete" status.
Anything unusable is skipped with a warning; one bad item never stops the scan. Scope is enforced:
only existing .py files inside the repository are scanned.
"""

import argparse
import ast
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
RULES = SKILL_DIR / "rules" / "django-unrestricted-upload.yaml"
STAGE_MAX_FILES = 25
TOOL_MAX_FILES = 6
TIMEOUT_SECONDS = 60
SEVERITIES = {"ERROR", "WARNING", "INFO"}
SKIP_DIRS = {".git", "venv", ".venv", "node_modules", "__pycache__", "migrations", "site-packages"}
LOCATION = re.compile(r"^(?P<path>.*?)(?::(?P<start>\d+)(?:\s*-\s*(?P<end>\d+))?)?$")


class ScanError(Exception):
    """A failure the caller records by category (e.g. semgrep_missing, outside_scope, timeout)."""

    def __init__(self, category, detail=""):
        self.category = category
        self.detail = detail
        super().__init__(f"{category}: {detail}" if detail else category)


# ---- Inventory parsing ---------------------------------------------------------------------------

def parse_inventory(source) -> dict:
    """Return the inventory as a dict from a dict, model, path or text."""
    if hasattr(source, "model_dump"):
        return source.model_dump(mode="json")
    if isinstance(source, dict):
        return source
    if isinstance(source, Path):
        source = source.read_text(encoding="utf-8")
    text = str(source).strip()
    candidates = [text]
    fenced = re.search(r"```(?:json)?\s*\n(.*?)\n```", text, re.DOTALL)
    if fenced:
        candidates.append(fenced.group(1))
    if "{" in text:
        candidates.append(text[text.index("{"): text.rindex("}") + 1])
    for candidate in candidates:
        try:
            data = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    raise ScanError("invalid_inventory", "no JSON object found in the discovery output")


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class Resolver:
    """Turns loosely written references into repository-relative .py files and line ranges."""

    def __init__(self, repo: Path):
        self.repo = repo.resolve()
        self.warnings: list[str] = []
        self._modules = None
        self._trees = {}

    def warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    # -- files --
    def inside(self, path: Path) -> str | None:
        try:
            return path.resolve().relative_to(self.repo).as_posix()
        except (ValueError, OSError):
            return None

    def file(self, text, *, strict=False):
        """'x.py', '/x.py', 'x.py:3-9', abs path... -> (relative path, start, end) or None."""
        raw = str(text).strip().strip("\"'`").replace("\\", "/")
        match = LOCATION.match(raw)
        path_text = match.group("path").strip() if match else raw
        start = int(match.group("start")) if match and match.group("start") else None
        end = int(match.group("end")) if match and match.group("end") else start
        if not path_text:
            return None
        path = Path(path_text)
        options = [path] if path.is_absolute() else []
        options.append(self.repo / path_text.lstrip("/").removeprefix("./"))
        for option in options:
            relative = self.inside(option)
            if relative is None:
                continue
            if not option.is_file():
                continue
            if option.suffix != ".py":
                self._reject(strict, "not_python", f"skipped {relative}: not a .py file")
                return None
            return relative, start, end
        if any(self.inside(option) is None for option in options) or ".." in Path(path_text).parts:
            self._reject(strict, "outside_scope", f"skipped {raw!r}: outside the repository")
        else:
            self._reject(strict, "not_found", f"skipped {raw!r}: file not found in the repository")
        return None

    def _reject(self, strict, category, message):
        if strict:
            raise ScanError(category, message)
        self.warn(message)

    def ref(self, item):
        """A SourceRef-like dict or a 'file:line' string -> (file, start, end) or None."""
        if isinstance(item, str):
            return self.file(item)
        if not isinstance(item, dict):
            return None
        if isinstance(item.get("source"), (dict, str)):  # an Observation
            return self.ref(item["source"])
        path = next((item[key] for key in ("file", "path", "artifact", "filename") if item.get(key)), None)
        if path is None:
            return None
        found = self.file(path)
        if found is None:
            return None
        start = next((item[key] for key in ("start_line", "start", "line") if isinstance(item.get(key), int)), found[1])
        end = next((item[key] for key in ("end_line", "end") if isinstance(item.get(key), int)), start)
        if start is not None and end is not None and end < start:
            start, end = end, start
        return found[0], start, end

    # -- code names --
    def modules(self):
        if self._modules is None:
            self._modules = [
                path for path in self.repo.rglob("*.py")
                if not SKIP_DIRS.intersection(path.relative_to(self.repo).parts)
                and self.inside(path)  # drops symlinks that resolve outside the repository
            ]
        return self._modules

    def tree(self, relative):
        if relative not in self._trees:
            try:
                self._trees[relative] = ast.parse((self.repo / relative).read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError, OSError):
                self._trees[relative] = None
        return self._trees[relative]

    def definition(self, relative, names):
        """Line range of a def/class path like ['UploadView', 'post'] (or just its last name)."""
        tree = self.tree(relative)
        if tree is None or not names:
            return None
        def walk(nodes, remaining):
            for node in nodes:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == remaining[0]:
                    if len(remaining) == 1:
                        start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
                        return start, node.end_lineno
                    found = walk(node.body, remaining[1:])
                    if found:
                        return found
            return None
        found = walk(tree.body, names)
        if found is None:
            for node in ast.walk(tree):  # nested or partially named: match the last name anywhere
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == names[-1]:
                    return min([node.lineno, *(d.lineno for d in node.decorator_list)]), node.end_lineno
        return found

    def code(self, text):
        """A dotted name, bare name or file reference -> (file, start, end) of the definition."""
        raw = str(text).strip().strip("\"'`").replace("()", "")
        if not raw:
            return None
        if "/" in raw or "\\" in raw or raw.endswith(".py") or re.search(r"\.py:\d", raw):
            return self.ref(raw)
        parts = [part for part in re.split(r"[.:]", raw) if part]
        # Longest dotted prefix that is a module in the repository.
        for size in range(len(parts), 0, -1):
            base = self.repo.joinpath(*parts[:size])
            for module in (base.with_suffix(".py"), base / "__init__.py"):
                if module.is_file() and (relative := self.inside(module)):
                    return self._with_definition(relative, parts[size:], raw)
        # A partial module name ("misc.store_uploaded_file"): match the module file by name.
        if len(parts) > 1:
            for size in range(len(parts) - 1, 0, -1):
                tail = Path(*parts[:size])
                matches = [m for m in self.modules() if m.with_suffix("").as_posix().endswith(tail.as_posix())]
                if len(matches) == 1:
                    return self._with_definition(self.inside(matches[0]), parts[size:], raw)
        # A bare or unresolved name: find a unique definition of the last name.
        name = parts[-1]
        hits = [(self.inside(m), r) for m in self.modules()
                if (r := self.definition(self.inside(m), [name])) is not None]
        if len(hits) == 1:
            relative, (start, end) = hits[0]
            return relative, start, end
        self.warn(f"skipped {raw!r}: {'ambiguous' if hits else 'no'} definition found in the repository")
        return None

    def _with_definition(self, relative, names, raw):
        if not names:
            return relative, None, None
        found = self.definition(relative, names)
        if found is None:
            self.warn(f"{raw!r}: {'.'.join(names)} not found in {relative}; using the whole file")
            return relative, None, None
        return relative, found[0], found[1]


# ---- Scope ---------------------------------------------------------------------------------------

def build_scope(inventory, repo: Path, max_files=STAGE_MAX_FILES):
    """Files to scan and, per entry point, the ranges findings are attributed by."""
    data = parse_inventory(inventory)
    resolver = Resolver(repo)
    if data.get("status") not in (None, "complete"):
        resolver.warn(f"inventory status is {data.get('status')!r}; scanning what it reports")
    entry_points, ordered = [], {}  # ordered: file -> priority (lower first if truncated)

    def add(found, priority):
        if found:
            ordered[found[0]] = min(priority, ordered.get(found[0], priority))
        return found

    def span(found):
        file, start, end = found
        return {"file": file, "start_line": start, "end_line": end}  # None lines = whole file

    seen_ids = set()
    for index, item in enumerate(as_list(data.get("entry_points"))):
        if not isinstance(item, dict):
            resolver.warn(f"skipped entry point #{index + 1}: not an object")
            continue
        ep_id = str(item.get("id") or f"EP-{index + 1}").strip()
        if not re.fullmatch(r"EP-\d+", ep_id) or ep_id in seen_ids:
            new_id = f"EP-{index + 1}"
            while new_id in seen_ids:
                new_id += "-dup"
            resolver.warn(f"entry point id {ep_id!r} is invalid or duplicated; using {new_id}")
            ep_id = new_id
        seen_ids.add(ep_id)

        views = [add(resolver.ref(ref), 0) for ref in as_list(item.get("handler_evidence"))]
        if item.get("view"):
            views.append(add(resolver.code(item["view"]), 0))
        helpers = [add(resolver.code(name), 1) for name in as_list(item.get("storage_helpers"))]
        forms = [add(resolver.code(name), 2) for name in as_list(item.get("forms"))]
        for ref in as_list(item.get("route_evidence")):
            add(resolver.ref(ref), 4)
        entry_points.append({
            "id": ep_id,
            "views": [span(found) for found in views if found],
            "helpers": [span(found) for found in helpers if found],
            "forms": [span(found) for found in forms if found],
        })
        if not any(found for found in [*views, *helpers]):
            resolver.warn(f"{ep_id}: no usable view or helper reference; its findings cannot be attributed")

    for observation in as_list(data.get("settings")):
        add(resolver.ref(observation), 3)
    if not entry_points:
        resolver.warn("inventory has no usable entry points")

    files = sorted(ordered, key=lambda file: (ordered[file], file))
    if len(files) > max_files:
        resolver.warn(f"scope truncated to {max_files} of {len(files)} files: {files[max_files:]}")
        files = files[:max_files]
    return {"files": files, "entry_points": entry_points, "warnings": resolver.warnings}


# ---- Semgrep -------------------------------------------------------------------------------------

def semgrep_binary():
    binary = shutil.which("semgrep")
    if binary is None:
        raise ScanError("semgrep_missing", "install Semgrep: https://semgrep.dev/docs/getting-started/")
    return binary


def semgrep_version():
    try:
        return subprocess.run([semgrep_binary(), "--version"], capture_output=True, text=True,
                              timeout=30).stdout.strip() or "unknown"
    except subprocess.TimeoutExpired:
        return "unknown"


def rules_sha256(rules=RULES):
    return hashlib.sha256(Path(rules).read_bytes()).hexdigest()


def run_rule_tests(timeout=TIMEOUT_SECONDS):
    """Run the annotated rule tests. Returns (passed, summary line)."""
    try:
        result = subprocess.run([semgrep_binary(), "--test", "--metrics=off", str(RULES.parent)],
                                capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("timeout", "rule tests") from exc
    output = result.stdout + result.stderr
    summary = next((line.strip() for line in output.splitlines() if "tests" in line and "/" in line), output[-300:])
    return result.returncode == 0 and "All tests passed" in output, summary


def run_semgrep(repo: Path, files, rules=RULES, timeout=TIMEOUT_SECONDS):
    """Run Semgrep on repository-relative files. No shell, fixed rules, no telemetry."""
    if not files:
        raise ScanError("empty_scope", "no scannable files")
    command = [semgrep_binary(), "--config", str(rules), "--metrics=off", "--json", "--quiet",
               "--disable-version-check", "--no-git-ignore", "--", *files]
    try:
        result = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("timeout", f"semgrep exceeded {timeout} s") from exc
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError("semgrep_error", (result.stderr or result.stdout)[-500:]) from exc
    if result.returncode not in (0, 1) and not output.get("results"):
        raise ScanError("semgrep_error", (result.stderr or "")[-500:])
    return output


def finding(result):
    """A Semgrep result -> a small dict. Works without a Semgrep login (no metavars/lines needed)."""
    extra = result.get("extra", {})
    severity = str(extra.get("severity", "WARNING")).upper()
    return {
        "rule_id": str(result.get("check_id", "unknown")).rsplit(".", 1)[-1],
        "severity": severity if severity in SEVERITIES else "WARNING",
        "message": " ".join(str(extra.get("message", "")).split()) or "(no message)",
        "location": {"file": Path(result["path"]).as_posix().removeprefix("./"),
                     "start_line": result["start"]["line"], "end_line": result["end"]["line"]},
    }


def contains(span, location):
    if span["file"] != location["file"]:
        return False
    if span["start_line"] is None:
        return True
    return span["start_line"] <= location["start_line"] and location["end_line"] <= span["end_line"]


def attribute(location, entry_points):
    """Entry point IDs a finding belongs to: its view first, then its helpers, then its forms."""
    for kind in ("views", "helpers", "forms"):
        owners = [ep["id"] for ep in entry_points if any(contains(span, location) for span in ep[kind])]
        if owners:
            return owners[:1] if kind == "views" else owners
    return [None]


# ---- Entry points --------------------------------------------------------------------------------

def scan_inventory(inventory, repo, *, max_files=STAGE_MAX_FILES, timeout=TIMEOUT_SECONDS):
    """Stage 2: scan the files the inventory reports. Returns a ScanCandidates-shaped dict."""
    repo = Path(repo).resolve()
    scope = build_scope(inventory, repo, max_files=max_files)
    output = run_semgrep(repo, scope["files"], timeout=timeout)
    rows = []
    for result in output.get("results", []):
        item = finding(result)
        for owner in attribute(item["location"], scope["entry_points"]):
            rows.append({**item, "entry_point_id": owner})
    rows.sort(key=lambda r: (r["entry_point_id"] or "~", r["location"]["file"], r["location"]["start_line"], r["rule_id"]))
    candidates = []
    for number, row in enumerate(rows, 1):
        candidates.append({"id": f"C-{number}", "entry_point_id": row["entry_point_id"], "rule_id": row["rule_id"],
                           "severity": row["severity"], "message": row["message"], "location": row["location"],
                           "related": []})
    # A view finding's related lines: the helper findings on the same entry point.
    for candidate in candidates:
        if candidate["entry_point_id"] and candidate["severity"] == "ERROR":
            candidate["related"] = [other["location"] for other in candidates
                                    if other is not candidate and other["entry_point_id"] == candidate["entry_point_id"]
                                    and other["rule_id"] == "django-upload-helper-unsanitized-name"]
    errors = output.get("errors", [])
    warnings = scope["warnings"] + [f"semgrep: {str(e.get('message', e))[:200]}" for e in errors]
    return {
        "candidates": candidates, "scanned_files": scope["files"], "warnings": warnings,
        "scan_errors": len(errors), "rules_sha256": rules_sha256(), "semgrep_version": semgrep_version(),
    }


def scan_paths(paths, repo, *, max_files=TOOL_MAX_FILES, timeout=TIMEOUT_SECONDS):
    """The agent tool: scan up to max_files files. Any out-of-scope path rejects the whole call."""
    repo = Path(repo).resolve()
    paths = as_list(paths)
    if not paths:
        raise ScanError("empty_scope", "pass at least one .py path")
    if len(paths) > max_files:
        raise ScanError("tool_limit", f"at most {max_files} files per call")
    resolver = Resolver(repo)
    files = list(dict.fromkeys(resolver.file(path, strict=True)[0] for path in paths))
    output = run_semgrep(repo, files, timeout=timeout)
    return {"scanned_files": files, "findings": [finding(r) for r in output.get("results", [])],
            "scan_errors": len(output.get("errors", []))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, help="Target repository root")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--inventory", help="Discovery output JSON file, or - for stdin")
    group.add_argument("--paths", nargs="+", help=f"Scan these files directly (max {TOOL_MAX_FILES})")
    group.add_argument("--test", action="store_true", help="Run the rule tests")
    parser.add_argument("--max-files", type=int, default=STAGE_MAX_FILES)
    args = parser.parse_args(argv)
    try:
        if args.test:
            passed, summary = run_rule_tests()
            print(summary)
            return 0 if passed else 1
        if args.repo is None:
            parser.error("--repo is required")
        if args.inventory:
            source = sys.stdin.read() if args.inventory == "-" else Path(args.inventory)
            result = scan_inventory(source, args.repo, max_files=args.max_files)
        else:
            result = scan_paths(args.paths, args.repo)
    except ScanError as exc:
        print(json.dumps({"error": exc.category, "detail": exc.detail}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
