---
name: semgrep-upload-scan
description: Scan Django code for unrestricted file upload (CWE-434) with the project's Semgrep rules, and interpret the findings. Use when a task asks for Semgrep evidence on upload views, storage helpers, forms or media settings.
metadata:
  owner: e-moreno (stage 2)
  rules: rules/django-unrestricted-upload.yaml
---

# Semgrep upload scan

Every Semgrep call in this project goes through [`scripts/scan_uploads.py`](scripts/scan_uploads.py). Agents do not run it directly: stage 2 calls it from Python, and the verification agent gets it as the `scan_uploads` tool. Python fixes the rules, keeps targets inside the repository and limits each call.

## When to use

- **Stage 2 (deterministic):** scan the files that discovery reported and attach each finding to an entry point.
- **Verification (agent tool):** re-run the rules on up to 6 files you are checking, for example after reading a helper, to see which lines the rules flag. A finding is a lead, not evidence: decide from the source you read.

## Using the `scan_uploads` tool

Pass repository-relative `.py` paths, for example `["taskManager/views.py", "taskManager/misc.py"]`. Up to 6 files per call. Paths outside the repository, missing files and non-Python files reject the call. The result lists each finding's `rule_id`, `severity`, `message` and `location` (file and lines).

## What the rules mean

| Rule | Severity | Meaning | What to check before deciding |
| --- | --- | --- | --- |
| `django-upload-client-controlled-filename` | ERROR | A file name or extension from the request reaches a write, storage call or `store_*` helper with no allow-list or validator first. | Trace the name to the written path. Look for an extension allow-list or content check the rule missed (for example in another function). |
| `django-upload-helper-unsanitized-name` | WARNING | A storage helper builds the destination path from a name parameter without sanitizing it. | Find the callers: it matters only if a caller passes a client-controlled name. |
| `django-filefield-without-validators` | WARNING | A `FileField` has no validators, so the form accepts any type. | Check whether the view validates the type itself. `form.is_valid()` alone does not. |
| `django-media-served-from-app-origin` | INFO | `MEDIA_ROOT` is served by the app, so an uploaded `.html` or `.svg` file runs in the app's origin. | Combine with an upload finding for impact; on its own it is configuration. |
| `django-upload-helper-os-system-command` | ERROR | A storage helper's name parameter reaches `os.system`, `os.popen` or `subprocess(..., shell=True)` (CWE-78). | Check whether the name can carry shell syntax. `shlex.quote` stops injection but not `../`. |
| `django-upload-helper-path-traversal` | WARNING | A storage helper joins a name parameter into a path or write call (CWE-22). | Check for `../` or an absolute name. `os.path.basename` on the name clears it. |
| `django-media-served-without-auth` | WARNING | `MEDIA_ROOT` is served under `MEDIA_URL`, so the download membership check is skipped (CWE-862). | Confirm the route is reachable without login or membership. |
| `django-upload-url-ssrf` | ERROR | A request value is fetched by `requests`, `urllib` or `httpx` with no host or scheme allow-list (CWE-918). | Check the URL branch of the upload view. Private addresses and cloud metadata are the impact. |

## Known blind spots

- **Weak checks look like allow-lists.** A write inside `if "image" in content_type:` is not flagged, even when the content type comes from the client or a server it chooses (VTM's URL upload). Review such branches by hand.
- **No cross-file data flow.** The view finding and the helper finding are separate; the workflow links them by entry point.
- **Name heuristics.** Helpers (`store_*`, `save_*_file`), name parameters (`name`, `title`, `filename`) and validators (`is_allowed_upload`, `validate_extension`) are matched by name.

## Scope from discovery (stage 2)

`scan_inventory()` reads the discovery output leniently and scans only what it reports: the files in each entry point's `handler_evidence` and `route_evidence`, the modules of its `view`, `storage_helpers` and `forms`, and the files in `settings`. References may be objects, `file:line` strings, dotted names (`taskManager.misc.store_uploaded_file`), partial names (`misc.store_uploaded_file`) or bare names. Anything unusable is skipped with a warning in the output; it never stops the scan.

Findings are attributed to an entry point by where they are: inside its view, then its storage helpers, then its forms. Configuration findings (`urls.py`, `settings.py`) and anything else in a scanned file get `entry_point_id: null`.

## Running it by hand

```console
python skills/semgrep-upload-scan/scripts/scan_uploads.py --test
python skills/semgrep-upload-scan/scripts/scan_uploads.py --repo ../vtm --inventory fixtures/sample_inventory.json
python skills/semgrep-upload-scan/scripts/scan_uploads.py --repo ../vtm --paths taskManager/views.py
```
