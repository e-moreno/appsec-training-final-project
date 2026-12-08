# appsec-training-final-project

## Authorization workflow (additional project track)

The VTM broken-object-authorization project is available alongside the original
file-upload workflow. **See [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md)** for
its architecture, answer key, offline demonstration, live local-model mode,
and report interpretation.

```console
python -m workflow.authorization --repo ../vtm --output-dir ../scripts/exercise-00a/results/capstone-vtm-structured
python -m unittest tests.test_authorization -v
```

These example paths assume this project is nested inside the course checkout.
Use explicit paths in a sibling-checkout layout. Open **`assessment.md`** in the
output directory first. Default results are labelled scripted; they are not
measured LLM accuracy. The command `python -m workflow.run_workflow` below still
runs the original upload workflow unchanged.

Black Hat AI enhanced appsec training final project: an agentic SAST workflow that finds **unrestricted file upload** vulnerabilities (CWE-434) in a Django application.

| | |
| --- | --- |
| Track | A · SAST (static analysis) |
| Vulnerability class | Unrestricted file upload (CWE-434), with related path, serving and storage issues on the same code paths |
| Target | [Vulnerable Task Manager (VTM)](https://github.com/redpointsec/vtm), an intentionally vulnerable Django app |
| Course | [absoluteappsec/nextgen](https://github.com/absoluteappsec/nextgen), [final group project brief](https://github.com/absoluteappsec/nextgen/blob/main/docs/final-group-project/README.md) |
| Status | Stage 2 (Semgrep scan) **implemented and tested on VTM**, packaged as the `semgrep-upload-scan` skill. DeepAgents scaffolding for all four stages **in place and tested offline**; stages 1, 3 and 4 in progress (see [Team and ownership](#team-and-ownership)). |

## Workflow

![Workflow pipeline: discovery, Semgrep scan, verification and reporting, with the contract each stage hands on and the Python check that guards it](docs/diagrams/pipeline.svg)

Blue stages use a model; the green stage is deterministic. Every limit shown is enforced in Python. What an agent can and cannot reach is in the [safety boundary diagram](docs/diagrams/boundary.svg). Diagram sources and the export script are in [`docs/diagrams/`](docs/diagrams/).

1. **Discovery.** A DeepAgents agent explores the VTM source through a read-only backend and maps every route that leads to upload handling, with the full URL path, the view, the storage helpers and the relevant settings.
2. **Semgrep scan.** Python runs the upload rules from the [`semgrep-upload-scan`](skills/semgrep-upload-scan/SKILL.md) skill on the files stage 1 reported (handler and route files, the modules of the view, storage helpers and forms, and the settings files) and joins each finding to the entry point it belongs to. Route mapping is discovery's job; anything discovery does not report is not scanned. The verification agent can call the same scanner as the `scan_uploads` tool.
3. **Verification.** Validates stage 2's candidates so that only true positives reach the report. A bounded DeepAgents task per entry point re-reads the code and decides each candidate for its CWE: `supported`, `rejected` or `unresolved`, citing only lines it read itself. Python then sets each decision's CWE from the candidate's rule and turns a `supported` decision that does not cite the candidate's location into `unresolved`. Only `supported` decisions go to reporting (`true_positives.json`); every decision stays in `decisions.json` and the report's ledger.
4. **Reporting.** A bounded agent uses the local `verified-security-report` skill
   and read-only `get_verified_decisions` tool, then writes the report. Python
   checks complete supported-decision coverage and evidence provenance.
   **See [docs/REPORTING.md](docs/REPORTING.md)** for this stage's skill, prompt,
   agent, tool, output sections, and tests.

The full design, including stage contracts, limits, the custom `scan_uploads` tool, security boundaries, the answer key and the evaluation plan, is in [docs/WORKFLOW_DESIGN.md](docs/WORKFLOW_DESIGN.md).

## Team and ownership

Each stage is a separate module with the same interface, so stages can be built in parallel.

| Stage | Module | Prompt / skill | Owner | Status |
| --- | --- | --- | --- | --- |
| 1. Discovery | [`workflow/stages/discovery.py`](workflow/stages/discovery.py) | [`prompts/discovery.md`](prompts/discovery.md), [`skills/upload-discovery-sweep/`](skills/upload-discovery-sweep/SKILL.md) (recall check) | TBD | From-scratch discovery prompt (sweep, route review, forward and backward tracing); Semgrep recall cross-check; tests. Not yet run against a real model |
| 2. Semgrep scan | [`workflow/stages/scan.py`](workflow/stages/scan.py), [`workflow/tools.py`](workflow/tools.py) | [`skills/semgrep-upload-scan/`](skills/semgrep-upload-scan/SKILL.md) | e-moreno | Done: rules, lenient inventory parsing, scan, attribution, `scan_uploads` tool, tests |
| 3. Verification | [`workflow/stages/verification.py`](workflow/stages/verification.py) | [`prompts/verification.md`](prompts/verification.md), [`skills/file-upload-review/`](skills/file-upload-review/SKILL.md) | e-moreno | Five-CWE prompt and skill; Python validation (CWE from the rule, supported must cite the candidate); only true positives passed on; skipped groups recorded; tests. Not yet run against a real model |
| 4. Reporting | [`workflow/stages/reporting.py`](workflow/stages/reporting.py), [`workflow/reporting_agent.py`](workflow/reporting_agent.py) | [`prompts/reporting.md`](prompts/reporting.md), [`verified-security-report`](skills/verified-security-report/SKILL.md) | TBD | Bounded report agent, decision snapshot tool, coverage checks, detailed Markdown and explicit fallback |
| Shared harness | [`workflow/harness.py`](workflow/harness.py), [`workflow/contracts.py`](workflow/contracts.py), [`workflow/run_workflow.py`](workflow/run_workflow.py) | | all | Done and tested |

**Working rules**

- **Contracts first.** Stages talk only through the Pydantic models in [`workflow/contracts.py`](workflow/contracts.py). Extra fields are rejected, so agree on a contract change before changing a prompt or a stage.
- **Limits live in [`workflow/config.py`](workflow/config.py)**, not in prompts: model calls, tool calls, seconds, tools and skills per stage.
- **Work on your stage alone** by loading saved outputs from earlier stages (`--inventory`, `--candidates`). [`fixtures/sample_inventory.json`](fixtures/sample_inventory.json) is a hand-checked discovery output for VTM, and [`fixtures/sample_candidates.json`](fixtures/sample_candidates.json) is the stage 2 output for it, so stages 2–4 do not need the earlier stages to work.
- **Keep the tests passing** (`python -m unittest discover -s tests -t .`) and add tests for your stage with the scripted model in [`tests/helpers.py`](tests/helpers.py). Tests make no model calls.
- **Use one model for every compared run** (default `deepseek-v4.1-flash-1017`), as the project brief requires.

## Repository layout

```
docs/
  AUTHORIZATION.md                  Additional authorization track and report guide
  WORKFLOW_DESIGN.md                 Workflow design and evaluation plan
workflow/
  authorization.py                  Authorization baseline, verification, and reporting CLI
  run_workflow.py                    Orchestrator and CLI (stop rules, run record)
  harness.py                         Bounded DeepAgents stage: budgets, tool policy, output and citation checks
  contracts.py                       Stage handoff formats (Pydantic)
  config.py                          Model, paths, per-stage limits, tools and skills
  course.py                          Imports from the course repository (one place)
  tools.py                           Loads the semgrep-upload-scan skill; scan_uploads tool for verification
  stages/                            discovery.py, scan.py, verification.py, reporting.py
prompts/                             One instruction file per model stage
  authorization.json                 Separate authorization context/analysis/validation prompts
skills/
  semgrep-upload-scan/               Stage 2 skill: every Semgrep call goes through it
    SKILL.md                         When and how to use it; what each rule finds; blind spots
    rules/                           Rule pack (8 rules, CWE-434, 78, 22, 862, 918) and its annotated tests
    scripts/scan_uploads.py          Lenient inventory parsing, scoped scan, attribution (stdlib only)
  file-upload-review/                Verification method per CWE (what supported, rejected and unresolved require)
  upload-discovery-sweep/            Stage 1 recall check: 11 site-finding rules over the whole repo,
                                     compared with a discovery inventory (never shown to the agent)
fixtures/
  ground-truth/authorization.json     Pinned authorization key: three positive cases and safe control
  sample_inventory.json              Hand-checked discovery output for VTM
  sample_candidates.json             Stage 2 output for that inventory
tests/                               Offline tests with a scripted model; live Semgrep tests on VTM
  test_authorization.py               Authorization tools, scoring, reporting, DeepAgents handoffs
```

## Setup

Requirements: [Semgrep](https://semgrep.dev/docs/getting-started/) (tested with 1.188.0, the free engine, no login needed) and Python 3.12. The workflow uses the course's virtual environment (DeepAgents 0.7.1, LangChain 1.3) and its model setup, so set up `nextgen` first by following its README.

VTM is a git submodule at `vtm/`, pinned to a fixed commit. Check it out, and clone the course repository next to this one:

```console
git submodule update --init vtm
git clone https://github.com/absoluteappsec/nextgen.git ../nextgen
```

Run the commands below from this repository's root. Use the course environment's Python, either by activating it (`source ../nextgen/venv/bin/activate`) or by calling `../nextgen/venv/bin/python`. Hosted model calls need `OPENAI_BASE_URL` and `OPENAI_API_KEY` in `../nextgen/.env`, plus `OPENAI_TIMEOUT_SECONDS=120` for the slower reasoning models. Never put keys in this repository.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VTM_DIR` | `vtm/` (submodule), else `../vtm` | Target repository |
| `NEXTGEN_DIR` | `../nextgen` | Course repository |
| `WORKFLOW_MODEL` | `deepseek-v4.1-flash-1017` | Model for every model stage |
| `WORKFLOW_OUTPUT_DIR` | `../nextgen/scripts/exercise-00a/results/final-project` | Run folders (the course's git-ignored results folder, as the brief asks) |

On macOS, add `KMP_DUPLICATE_LIB_OK=TRUE` if Python reports an OpenMP conflict (the course's known workaround).

## Running the workflow

```console
python -m workflow.run_workflow                          # all four stages
python -m workflow.run_workflow --stop-after discovery   # stage 1 only
python -m workflow.run_workflow --inventory fixtures/sample_inventory.json --stop-after scan   # stage 2 only, no model
python -m workflow.run_workflow --inventory <run>/inventory.json --candidates <run>/candidates.json   # stages 3-4
```

Each run writes `<output dir>/<run id>/`:

| File | Contents |
| --- | --- |
| `record.json` | Configuration (model, target and workflow commits, hashes of prompts, skills and rules), and for every stage: status, error category, model and tool calls, lines read, token usage, time and the **raw final model message** |
| `inventory.json`, `candidates.json`, `decisions.json` | Each stage's validated output; reusable with `--inventory` / `--candidates` |
| `true_positives.json` | The supported decisions only: what reporting receives |
| `report.json`, `report.md` | The report; `report.md` falls back to a decision table if the reporting stage fails |

**Stop rules:** a failed discovery or scan stops the run. Each verification task fails on its own without stopping the others; groups beyond the sixth are recorded as `skipped`. Reporting runs if at least one verification task succeeded, and receives only the supported decisions.

**Failure categories** in the record: `incomplete_stage`, `invalid_output`, `unsupported_reference` (cited lines the stage did not read), `unauthorized_tool`, `tool_limit`, `model_limit`, `deadline`, `graph_limit`, `execution_failure` (provider errors and timeouts), `missing_or_duplicate_decisions`, `unsupported_finding`; stage 2 adds `rules_failed`, `invalid_inventory`, `empty_scope`, `semgrep_missing`, `semgrep_error`, `timeout`, `tool_limit`, `outside_scope`, `not_python`, `not_found`.

## Tests

```console
python -m unittest discover -s tests -t .                       # 75 tests, no API calls
semgrep --test --metrics=off skills/semgrep-upload-scan/rules/   # rules: 8/8
semgrep --test --metrics=off skills/upload-discovery-sweep/rules/   # discovery rules: 11/11
python skills/semgrep-upload-scan/scripts/scan_uploads.py --test # same, through the skill
```

The harness tests check that a stage completes after reading and citing correctly, and that each of these is rejected:
- a citation outside the lines it read
- an answer with no reads
- a tool the stage isn't allowed
- a batch of tool calls over budget (none of it runs; the stage gets one answer turn without tools and the record sets `budget_overrun`)
- an `incomplete` status
- invalid JSON
- a read outside the repository

## Semgrep rules

Two rule packs with different jobs. Stage 2's pack (below) finds **vulnerabilities** in the files discovery reports. The [`upload-discovery-sweep`](skills/upload-discovery-sweep/SKILL.md) pack finds upload **sites** across the whole repository and checks discovery's recall:

```console
python skills/upload-discovery-sweep/scripts/sweep.py --repo ../vtm --inventory <run>/inventory.json --out sweep.json
```

On VTM with the sample inventory, 10 of 11 Python entry and indirect hits are accounted for. The remaining hit is the MCP tool's URL fetch, which is outside the URLconf.

### Upload vulnerabilities · `skills/semgrep-upload-scan/rules/django-unrestricted-upload.yaml`

| Rule | Severity | Finds |
| --- | --- | --- |
| `django-upload-client-controlled-filename` | ERROR | In a view, a file name or extension from the request reaches `open(..., 'w')`, `os.path.join`, `storage.save`, `shutil.move` or a `store_*`/`save_*` helper, with no allow-list check or validator first. `form.is_valid()` does not count as validation. |
| `django-upload-helper-unsanitized-name` | WARNING | A storage helper builds the destination path from a `name`/`title`/`filename` parameter without sanitizing it. Covers helpers in other modules, which the first rule cannot follow. |
| `django-filefield-without-validators` | WARNING | `forms.FileField` or `models.FileField` without `validators=`. |
| `django-media-served-from-app-origin` | INFO | `MEDIA_ROOT` served by the app itself, which turns an `.html` or `.svg` upload into stored XSS. |
| `django-upload-helper-os-system-command` | ERROR | A storage helper's name parameter reaches a shell command (`os.system`, `os.popen`, `subprocess` with `shell=True`). CWE-78. |
| `django-upload-helper-path-traversal` | WARNING | A storage helper's name parameter is joined into a path or write call without sanitising. CWE-22. |
| `django-media-served-without-auth` | WARNING | `MEDIA_ROOT` served under `MEDIA_URL`, so the download membership check is skipped. CWE-862. |
| `django-upload-url-ssrf` | ERROR | A request value is fetched server-side (`requests`, `urllib`, `httpx`) with no host or scheme allow-list. CWE-918. |

Stage 2 does not scan the whole repository. It scans only what discovery reported:

```console
python skills/semgrep-upload-scan/scripts/scan_uploads.py --repo ../vtm --inventory fixtures/sample_inventory.json
python skills/semgrep-upload-scan/scripts/scan_uploads.py --repo ../vtm --paths taskManager/misc.py
python -m workflow.run_workflow --inventory fixtures/sample_inventory.json --stop-after scan
```

**Reading discovery output leniently.** The scanner accepts the inventory as a model, dict, JSON file or raw model text (fenced or with prose around it). Unusable references become warnings in `candidates.json` instead of failures: leading `/` or `./`, `file:line` strings, Windows separators, absolute paths inside the repository, dotted, partial (`misc.store_file`) or bare helper and form names, and invalid or duplicate entry-point ids. Paths outside the repository (`..`, absolute paths, symlinks), non-`.py` files and missing files are skipped. The scope is capped at 25 files; the agent tool at 6 per call.

### Tests

The rule pack has an annotated test file (`ruleid:` must match, `ok:` must not):

```console
semgrep --test --metrics=off skills/semgrep-upload-scan/rules/
```

Expected: `8/8: ✓ All tests passed`.

## Results on VTM

Stage 2 output for the sample inventory: [`fixtures/sample_candidates.json`](fixtures/sample_candidates.json) (16 candidates from a live Semgrep 1.188.0 scan at VTM `3bafac5`, 0 warnings, 0 errors).

| Severity | Location | Finding |
| --- | --- | --- |
| ERROR | `taskManager/views.py:282` | Project upload: extension from the client's file name, base name from `POST['name']`, no allow-list |
| ERROR | `taskManager/views.py:821` | Profile picture: client file name stored unchanged |
| WARNING | `taskManager/misc.py:21`, `:41`, `:60` | Storage helpers join the client name into `MEDIA_ROOT` |
| WARNING | `taskManager/forms.py:68`, `:85` | `FileField`s with no validators (attributed through the inventory's `forms`) |
| INFO | `taskManager/urls.py:41` | Uploads served from the application's origin |

These are **candidates** for the verification stage, not confirmed findings.

### Known limitations

- **The URL upload branch is missed** (`views.py:273`). The write is inside `if "image" in content_type:`, which matches the rules' allow-list exclusion, but the header comes from a server the attacker chooses. It is in the answer key as a test for the discovery and verification stages.
- **No cross-file data flow** in the free Semgrep engine. The view-level and helper-level findings are connected by the workflow, not by Semgrep.
- **Name-based heuristics** for storage helpers, filename parameters and validators fit VTM and may need adjusting for other apps.
- Without a Semgrep login, the JSON output omits captured values (`metavars`, `lines`); the rule messages still include them.

## Safety

- Analyze only VTM, an intentionally vulnerable application, on your own machine. VTM is never run or imported by these tools.
- Semgrep runs locally with `--metrics=off`; no code or results are uploaded.
- Model stages send the VTM source they read to the configured model provider (CheaperInference by default). Use only public, intentionally vulnerable targets, or a local Ollama model.
- Keep API keys in the course `.env` and out of this repository and its outputs.
- The agents get read-only file access and no shell; limits are enforced in Python, not in prompts. See [the design](docs/WORKFLOW_DESIGN.md#7-security-boundaries).

## License

See [LICENSE](LICENSE).
