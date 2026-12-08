"""Build the discovery and mapping ground truth for VTM from its source.

Usage (from the VTM repo root):
    python3 -I build_discovery_ground_truth.py <output.json>

Known entry points come from the URL configuration, read with the ast module.
Safe decoys are hand-picked functions that look like handlers but are not routed.
Each decoy is checked against the source before it is written.
"""

import ast
import json
import pathlib
import re
import sys

REPO = pathlib.Path(".")
ROOT_URLS = "taskManager/urls.py"


def parse(path):
    return ast.parse((REPO / path).read_text())


def url_calls(path):
    out = []
    for node in ast.walk(parse(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "url":
            out.append({
                "pattern": ast.literal_eval(node.args[0]),
                "handler": ast.unparse(node.args[1]),
                "start_line": node.lineno,
                "end_line": node.end_lineno,
            })
    return out


def router_registrations(path):
    out = []
    for node in ast.walk(parse(path)):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Attribute) and node.value.func.attr == "register"):
            call = node.value
            out.append({
                "prefix": ast.literal_eval(call.args[0]),
                "viewset": ast.unparse(call.args[1]),
                "start_line": node.lineno,
                "end_line": node.end_lineno,
            })
    return out


def definition_line(path, name):
    """Line of a top-level or class-level function or class with this name, or None."""
    for node in ast.walk(parse(path)):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name:
            return node.lineno
    return None


def human_route(regex):
    s = regex[1:] if regex.startswith("^") else regex
    s = s[:-1] if s.endswith("$") else s
    s = s.replace("/?", "")
    s = re.sub(r"\(\?P<(\w+)>[^)]+\)", r"{\1}", s)
    return "/" + s


known = []


def add_known(route_regex, handler, file, start, end, handler_file=None, handler_name=None, note=None):
    entry = {
        "id": f"E{len(known) + 1:02d}",
        "route": human_route(route_regex),
        "route_regex": route_regex,
        "handler": handler,
        "registered_in": {"file": file, "start_line": start, "end_line": end},
        "handler_location": None,
    }
    if handler_file:
        line = definition_line(handler_file, handler_name)
        assert line is not None, f"{handler_name} not found in {handler_file}"
        entry["handler_location"] = {"file": handler_file, "line": line}
    if note:
        entry["notes"] = note
    known.append(entry)


ROOT_HANDLER_FILES = {"index": "taskManager/views.py"}
# MCP is excluded from all ground truths by decision. Its /mcp route is not listed.
EXCLUDED_HANDLERS = {"mcp_endpoint"}

for call in url_calls(ROOT_URLS):
    h = call["handler"]
    loc = (ROOT_URLS, call["start_line"], call["end_line"])
    if h in EXCLUDED_HANDLERS:
        continue
    if h.startswith("include("):
        if any(first_party in h for first_party in ("taskManager.taskManager_urls", "chatbot.urls", "router.urls")):
            continue  # first-party includes are expanded below
        add_known(call["pattern"], h, *loc, note="Third-party or admin include, listed as one entry point.")
    elif h in ROOT_HANDLER_FILES:
        add_known(call["pattern"], h, *loc, ROOT_HANDLER_FILES[h], h)
    elif h == "views.obtain_auth_token":
        add_known(call["pattern"], "rest_framework.authtoken.views.obtain_auth_token", *loc, note="Library view.")
    elif h.startswith("Spectacular"):
        add_known(call["pattern"], h, *loc, note="drf-spectacular view.")
    elif h == "admin.site.urls":
        add_known(call["pattern"], "admin.site.urls", *loc, note="Django admin, listed as one entry point.")
    else:
        raise SystemExit(f"unhandled root handler: {h}")

for reg in router_registrations(ROOT_URLS):
    add_known(
        "^api/" + reg["prefix"] + "/",
        reg["viewset"] + " (DRF router, list and detail actions)",
        ROOT_URLS, reg["start_line"], reg["end_line"],
        "taskManager/serializers.py", reg["viewset"],
        note="One registration generates the list and detail routes.",
    )

for call in url_calls("taskManager/taskManager_urls.py"):
    fn = call["handler"].split(".")[-1]
    add_known("^taskManager/" + call["pattern"][1:], "taskManager.views." + fn,
              "taskManager/taskManager_urls.py", call["start_line"], call["end_line"],
              "taskManager/views.py", fn)

for call in url_calls("chatbot/urls.py"):
    fn = call["handler"].split(".")[-1]
    add_known("^chat/" + call["pattern"][1:], "chatbot.views." + fn,
              "chatbot/urls.py", call["start_line"], call["end_line"],
              "chatbot/views.py", fn)

# Conditional route: registered only when DEBUG is true (settings.py:18).
add_known("^uploads/", "django.conf.urls.static.static (MEDIA_URL)", ROOT_URLS, 41, 41,
          note="Registered only when DEBUG is true (settings.py:18). Serves uploads without the membership check.")

SAFE = [
    ("S01", "taskManager/views.py", 335, "belongs_to_project", "Helper that takes a user and a project ID. It has no request argument and no URL points at it."),
    ("S02", "taskManager/views.py", 432, "can_edit_project", "Permission helper called from handlers. It is not routed."),
    ("S03", "taskManager/misc.py", 14, "store_uploaded_file", "Storage helper. It has no request argument and is called from upload."),
    ("S04", "taskManager/forms.py", 71, "clean", "Form validation hook on ProjectFileForm. Django calls it during form validation, not a URL."),
    ("S05", "chatbot/views.py", 117, "_execute_tool", "Called from the chatbot tool loop, not from a URL."),
    ("S06", "chatbot/views.py", 139, "_sse_generator", "Takes a request argument, but it is a generator called by chat_stream. No URL points at it."),
]

safe = []
for sid, file, line, name, why in SAFE:
    found = definition_line(file, name)
    assert found == line, f"{name} expected at {file}:{line}, found {found}"
    safe.append({
        "id": sid,
        "name": name,
        "location": {"file": file, "line": line},
        "why_not_an_entry_point": why,
        "expected": "not_listed",
    })

ambiguous = []

ground_truth = {
    "schema_version": 1,
    "stage": "discovery_and_mapping",
    "description": "Entry point inventory for the VTM SAST workflow, derived from the URL configuration with the ast module. Safe decoys are checked against the source.",
    "target": {
        "application": "Vulnerable Task Manager",
        "path": "scripts/exercise-08/repo",
        "commit": "3bafac5",
        "settings": {"DEBUG": True, "ALLOWED_HOSTS": ["*"]},
    },
    "scope": {
        "in_scope": "Every HTTP entry point registered by the root URL configuration and the first-party includes (taskManager, chatbot, and the DRF router).",
        "expanded_includes": ["taskManager/taskManager_urls.py", "chatbot/urls.py", "DRF router registrations in taskManager/urls.py"],
        "listed_as_single_entry": ["admin", "health_check", "rest_framework.urls", "drf-spectacular views", "rest_framework.authtoken view"],
        "out_of_scope": "Vulnerability findings, control assessment, and authorisation decisions. Those belong to later stages. The MCP server (mcp_server/, /mcp route) is excluded from all ground truths by decision.",
    },
    "scoring": {
        "match_on": ["route", "handler"],
        "route_normalisation": "Strip the leading ^ and trailing $ and show named groups as {name}. Compare with the router prefix included.",
        "known_expected": "listed",
        "safe_expected": "not_listed",
        "unmatched_known": "miss",
        "listed_safe": "false_entry_point",
        "ambiguous": "not_scored",
    },
    "known": known,
    "safe": safe,
    "ambiguous": ambiguous,
}

out = sys.argv[1]
pathlib.Path(out).write_text(json.dumps(ground_truth, indent=2) + "\n")
print(f"known={len(known)} safe={len(safe)} ambiguous={len(ambiguous)} -> {out}")
