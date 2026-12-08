#!/usr/bin/env python3
"""Whole-repository Semgrep sweep for file upload SITES, used to cross-check discovery recall.

Not a stage and not an agent tool: the discovery agent works from scratch and never sees this output.

  python skills/upload-discovery-sweep/scripts/sweep.py --repo ../vtm
  python skills/upload-discovery-sweep/scripts/sweep.py --repo vtm --scope taskManager --inventory <run>/inventory.json
  python skills/upload-discovery-sweep/scripts/sweep.py --repo ../vtm --baseline sweep_baseline.json --fail-on-new

With --inventory, every entry/indirect hit is checked against the inventory: a hit is accounted for when
its line lies inside a cited range (route, handler, auth or settings evidence), a missing_information
item names it as "path:line" or "path:start-end", or (for file fields) its module holds a form the
inventory lists. Template and JavaScript hits are listed apart as "client_side": the contract has no
place for them, so check by hand that the view they post to is an entry point. Python hits left over
are what discovery may have missed.

Fingerprints use rule id + path + matched text (whitespace normalised), not line numbers, so edits that
shift lines are not reported as new sites in the baseline diff.

Exit codes: 0 ok · 1 new sites (--fail-on-new) or unaccounted entry/indirect hits (--fail-on-unaccounted)
· 2 rule tests failed, Semgrep missing or scan errors.
Stdlib only, like scan_uploads.py.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
RULES = SKILL_DIR / "rules" / "upload-discovery.yaml"
EXCLUDE = ("venv", "*venv", ".venv", "node_modules", "migrations", "static/*/vendor")
RECALL_GROUPS = ("entry", "indirect")
LINE_REF = re.compile(r"([\w./-]+\.\w+):(\d+)(?:-(\d+))?")
TIMEOUT_SECONDS = 300


def semgrep():
    binary = shutil.which("semgrep")
    if not binary:
        raise SystemExit("semgrep not found on PATH (tested with 1.188.0)")
    return binary


def test_rules():
    result = subprocess.run([semgrep(), "--test", "--metrics=off", str(RULES.parent)],
                            capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def scan(repo: Path, extra_exclude=(), scope=()):
    """Semgrep honours .gitignore and .semgrepignore, but still scans untracked files that are not ignored."""
    command = [semgrep(), "scan", "--config", str(RULES), "--metrics=off", "--json", "--quiet"]
    for pattern in (*EXCLUDE, *extra_exclude):
        command += ["--exclude", pattern]
    targets = list(scope) or ["."]
    for target in targets:  # same rule as the harness: folders inside the target only
        path = (repo / target).resolve()
        if not path.is_relative_to(repo.resolve()) or not path.is_dir():
            raise SystemExit(f"--scope {target!r} is not a folder inside {repo}")
    result = subprocess.run(command + targets, cwd=repo, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"semgrep produced no JSON (exit {result.returncode}): {result.stderr[:500]}") from exc


def snippet(repo: Path, path, start, end):
    try:
        lines = (repo / path).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return " ".join(" ".join(lines[start - 1:end]).split())


def build_sites(repo: Path, raw):
    sites, seen = [], {}
    for result in raw.get("results", []):
        rule = result["check_id"].split(".")[-1]
        meta = result.get("extra", {}).get("metadata", {})
        path = result["path"].removeprefix("./")
        start, end = result["start"]["line"], result["end"]["line"]
        text = snippet(repo, path, start, end)
        base = hashlib.sha256(f"{rule}|{path}|{text}".encode()).hexdigest()[:16]
        count = seen.get(base, 0)  # same snippet twice in one file: keep both
        seen[base] = count + 1
        sites.append({"fingerprint": f"{base}-{count}", "rule": rule, "group": meta.get("group", "unknown"),
                      "kind": meta.get("kind", "unknown"), "path": path, "line": start, "code": text[:200]})
    sites.sort(key=lambda s: (s["path"], s["line"], s["rule"]))
    return sites


# ---- Recall check against a discovery inventory ---------------------------------------------------

def inventory_ranges(inventory):
    """(file, start, end) for every SourceRef and every path:line named in missing_information."""
    ranges = []

    def walk(value):
        if isinstance(value, dict):
            if {"file", "start_line", "end_line"} <= value.keys():
                ranges.append((str(value["file"]).lstrip("/"), int(value["start_line"]), int(value["end_line"])))
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(inventory)
    for item in inventory.get("missing_information", []):
        for path, start, end in LINE_REF.findall(str(item)):
            ranges.append((path.lstrip("/"), int(start), int(end or start)))
    return ranges


def form_modules(inventory):
    """taskManager.forms.ProjectFileForm -> taskManager/forms.py, for every form an entry point lists."""
    return {"/".join(name.split(".")[:-1]) + ".py"
            for entry in inventory.get("entry_points", []) for name in entry.get("forms", []) if "." in name}


def recall_check(sites, inventory):
    ranges = inventory_ranges(inventory)
    forms = form_modules(inventory)

    def accounted(site):
        if site["rule"] == "upload-entry-file-field" and site["path"] in forms:
            return True
        return any(f == site["path"] and s <= site["line"] <= e for f, s, e in ranges)

    relevant = [s for s in sites if s["group"] in RECALL_GROUPS]
    python = [s for s in relevant if s["path"].endswith(".py")]
    missed = [s for s in python if not accounted(s)]
    return {"relevant_hits": len(python), "accounted": len(python) - len(missed), "unaccounted": missed,
            "client_side": [s for s in relevant if not s["path"].endswith(".py")]}


# ---- Baseline diff --------------------------------------------------------------------------------

def baseline_diff(sites, baseline_path: Path):
    old = {}
    if baseline_path.exists():
        old = {s["fingerprint"]: s for s in json.loads(baseline_path.read_text())["sites"]}
    current = {s["fingerprint"] for s in sites}
    return ([s for s in sites if s["fingerprint"] not in old],
            [s for fp, s in old.items() if fp not in current])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", required=True, type=Path, help="target repository root")
    parser.add_argument("--inventory", type=Path, help="discovery output (UploadInventory JSON) to check")
    parser.add_argument("--out", type=Path, help="write the full result JSON here (default: stdout)")
    parser.add_argument("--baseline", type=Path, help="reviewed site list to diff against")
    parser.add_argument("--update-baseline", action="store_true", help="accept current sites as reviewed")
    parser.add_argument("--fail-on-new", action="store_true")
    parser.add_argument("--fail-on-unaccounted", action="store_true")
    parser.add_argument("--exclude", action="append", default=[], help="extra path pattern to skip (repeatable)")
    parser.add_argument("--scope", action="append", default=[],
                        help="folder to sweep, relative to --repo (repeatable; default: whole repo). "
                             "Match the discovery stage's source_paths, e.g. --scope taskManager")
    parser.add_argument("--skip-rule-tests", action="store_true")
    args = parser.parse_args(argv)
    repo = args.repo.resolve()

    if not args.skip_rule_tests:
        ok, output = test_rules()
        if not ok:
            print(output, file=sys.stderr)
            return 2

    raw = scan(repo, args.exclude, args.scope)
    if raw.get("errors"):  # a file Semgrep could not parse is a blind spot: never pass silently
        for error in raw["errors"]:
            print(f"semgrep error: {error.get('message', error)}", file=sys.stderr)
        return 2

    sites = build_sites(repo, raw)
    result = {"repo": str(repo), "rules_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(), "sites": sites}
    by_group = {}
    for site in sites:
        by_group[site["group"]] = by_group.get(site["group"], 0) + 1
    print(f"sites: {len(sites)} {by_group}", file=sys.stderr)
    status = 0

    if args.inventory:
        recall = recall_check(sites, json.loads(args.inventory.read_text()))
        result["recall"] = recall
        print(f"Python entry/indirect hits accounted for by the inventory: "
              f"{recall['accounted']}/{recall['relevant_hits']}", file=sys.stderr)
        for site in recall["unaccounted"]:
            print(f"  ? [{site['group']}] {site['path']}:{site['line']} {site['rule']}  {site['code'][:80]}",
                  file=sys.stderr)
        print(f"client-side hits to check by hand: {len(recall['client_side'])}", file=sys.stderr)
        for site in recall["client_side"]:
            print(f"  ~ {site['path']}:{site['line']} {site['rule']}", file=sys.stderr)
        if recall["unaccounted"] and args.fail_on_unaccounted:
            status = 1

    if args.baseline:
        if args.update_baseline:
            args.baseline.write_text(json.dumps({"sites": sites}, indent=2) + "\n")
            print(f"baseline updated: {len(sites)} sites -> {args.baseline}", file=sys.stderr)
        else:
            added, removed = baseline_diff(sites, args.baseline)
            result["baseline_diff"] = {"added": added, "removed": removed}
            print(f"added: {len(added)}  removed: {len(removed)}", file=sys.stderr)
            for site in added:
                print(f"  + [{site['group']}] {site['path']}:{site['line']} {site['rule']}", file=sys.stderr)
            for site in removed:
                print(f"  - [{site['group']}] {site['path']}:{site['line']} {site['rule']}", file=sys.stderr)
            if added and args.fail_on_new:
                status = 1

    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        args.out.write_text(text)
    else:
        sys.stdout.write(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
