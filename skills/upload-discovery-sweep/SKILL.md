---
name: upload-discovery-sweep
description: Whole-repository Semgrep sweep for file upload sites (entry points, indirect uploads, storage sinks, serving), used to cross-check stage 1 discovery recall. Not loaded into any agent.
metadata:
  owner: stage 1 (discovery)
  rules: rules/upload-discovery.yaml
---

# Upload discovery sweep

Stage 1 is an agent that finds upload sites **from scratch** and is never given a candidate list. This
skill is the deterministic check on its recall. It runs site-finding rules over the whole target and
reports any hit that the discovery inventory does not account for.

It is separate from [`semgrep-upload-scan`](../semgrep-upload-scan/SKILL.md) (stage 2). Those rules find
**vulnerabilities** in the files discovery reports. These rules find **sites** anywhere, accept noise, and
are always `INFO`.

**Keep its output away from the discovery agent.** Feeding hits into the prompt turns discovery into
triage and hides recall problems.

## Rules

| Rule | Group | Finds |
| --- | --- | --- |
| `upload-entry-request-files` | entry | `request.FILES` read |
| `upload-entry-file-field` | entry | `FileField` / `ImageField` on a form, model or serializer |
| `upload-entry-api-parser` | entry | `MultiPartParser`, `FileUploadParser` |
| `upload-entry-template-form` | entry | `enctype="multipart/form-data"`, `type="file"` in templates |
| `upload-entry-js-formdata` | entry | `new FormData(...)` in templates or JS |
| `upload-indirect-url-fetch` | indirect | `requests.*`, `urlopen`, `urlretrieve`, `httpx.*` |
| `upload-sink-file-write` | sink | `open(..., 'w'/'a'/'x')`, `write_bytes`, `default_storage.save`, `.chunks()` |
| `upload-sink-fs-operation` | sink | `os.system`, `subprocess.*`, `shutil.*`, rename, mkdir, chmod |
| `upload-sink-media-root` | sink | `MEDIA_ROOT` defined or used |
| `upload-serve-media` | serve | `static(settings.MEDIA_URL)`, `MEDIA_URL`, `FileResponse`, `serve`, `Content-Disposition` |
| `upload-serve-file-read` | serve | `open(path)` / `open(path, 'r'/'rb')` |

Rule ids are stable: add new rules instead of renaming. Every rule has a `ruleid:` case in
`rules/upload-discovery.py` or `.html`. A `ruleid:` comment applies to the line *after* it.

## Running it

```console
semgrep --test --metrics=off skills/upload-discovery-sweep/rules/          # 11/11
python skills/upload-discovery-sweep/scripts/sweep.py --repo ../vtm         # all sites, JSON on stdout
python skills/upload-discovery-sweep/scripts/sweep.py --repo vtm --scope taskManager \
    --inventory <run>/inventory.json --out sweep.json                       # recall check
python skills/upload-discovery-sweep/scripts/sweep.py --repo ../vtm \
    --baseline sweep_baseline.json --fail-on-new                            # CI gate on new sites
```

## Reading the recall check

The check covers only Python hits in the `entry` and `indirect` groups. A hit counts as accounted for when:
- its line lies inside a range the inventory cites,
- a `missing_information` item names it as `path:line` or `path:start-end`, or
- it is a file field in the module of a form the inventory lists.

- `unaccounted`: possible misses. Check each one. If discovery should have found it, improve the
  prompt's "What counts as an upload site" or sweep table, **never by naming the site**.
- `client_side`: template and JS hits. The contract has no place for these, so check by hand that the view
  they post to is an entry point. A multipart form with no file input is a decoy and should appear as
  `ruled out:`.

Use `--scope` to match the discovery stage's `source_paths` (`taskManager`), or the check counts sites
the agent could never see. On VTM with `--scope taskManager` and
[`fixtures/sample_inventory.json`](../../fixtures/sample_inventory.json): 10/10 accounted for. Without
`--scope`: 10/11, the extra hit being the MCP tool's URL fetch in `mcp_server/`.

## Blind spots

- Semgrep honours `.gitignore` but scans untracked files that are not ignored. Point `--repo` at a clean
  clone, or pass `--exclude` for local tooling folders.
- Pattern-based: no data flow. A custom upload helper with an unusual name is found only through its
  callers' `request.FILES`.
- The `entry_points` line ranges come from the model; a correct but narrow `handler_evidence` range can make a
  hit look unaccounted.
