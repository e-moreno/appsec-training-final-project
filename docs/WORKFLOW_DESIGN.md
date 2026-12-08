# Agentic SAST workflow · Unrestricted file upload in VTM

**Track:** A (SAST) · **Vulnerability class:** unrestricted file upload (CWE-434) · **Target:** [Vulnerable Task Manager](https://github.com/redpointsec/vtm), Django
**Status:** design. Nothing in this document is implemented yet unless marked *exists*.

## 1. Objective and scope

**Security question:** Which VTM routes accept a file and store it without restricting its name, type or content, and what can an attacker do with that?

| Item | Decision |
| --- | --- |
| In scope | Every Django view reachable from `ROOT_URLCONF` that receives a file (`request.FILES`, upload parsers) or fetches one to store it, plus the storage helpers and settings those views use (`MEDIA_ROOT`, how media is served). |
| Out of scope | Other vulnerability classes, except as **related observations** when they sit on an upload path (for example SSRF in URL upload, command injection in the `mv` helper). The bundled `mcp_server` app is not wired into any tool. VTM is never run or imported. |
| Target version | Record the VTM commit SHA in every run (`git -C ../vtm rev-parse HEAD`). |
| Model | `deepseek-v4.1-flash-1017` on CheaperInference, `OPENAI_TIMEOUT_SECONDS=120`. The same model and settings for every compared run. Fallback: `qwen3-235b-a22b-2507`. If we switch, we rerun the baseline. |

## 2. Architecture

![Workflow pipeline](diagrams/pipeline.svg)

![Safety boundary: every tool call passes through Python before it reaches anything](diagrams/boundary.svg)

Sources: [`diagrams/pipeline.mmd`](diagrams/pipeline.mmd), [`diagrams/boundary.mmd`](diagrams/boundary.mmd). `tests/test_diagrams.py` fails if their limits, tools, skills or rule counts drift from the code; re-export with `sh docs/diagrams/export.sh`.

**Why this order.** The model maps the application first, because that is the part Semgrep cannot do well (it does not follow `include()` prefixes or cross-file calls). Semgrep then finds upload vulnerabilities deterministically and repeatably, and Python joins each finding to the routes discovery found. Route mapping is discovery's job only; Semgrep does not map routes. The verifier re-reads the code independently, so neither the model's map nor Semgrep's pattern matching is trusted without evidence. Reporting only formats what verification supported.

**Stop and continue rules.** Stage 1 or 2 failing stops the run (there is nothing to verify); a scan with no candidates ends it as `complete_no_candidates`. In stage 3, the candidates are grouped by entry point (candidates with none form their own group), and each group is one bounded task, up to 6 tasks. A failed task produces no decisions: its error category is kept in its task record, its candidates are absent from `decisions.json`, and the other tasks continue. Groups beyond the sixth are not verified, and no record notes them. Stage 4 runs if at least one task succeeded (otherwise `failed_verification`); if its check fails, `report.md` falls back to a plain table of the decisions.

## 3. Components

| Component | Source | Status |
| --- | --- | --- |
| Stage harness: call, tool and time limits; strict output parsing; citation checks | `nextgen/scripts/exercise-08/agent_workflow.py` (`StagePolicy`, `parse_output`, `covered`, `observed_reads`) | *exists*, adapt |
| Read-only repository access (`ls`, `read_file`, `glob`, `grep`) with a `/skills/` mount | `nextgen/scripts/exercise-08/sast_scope.py` (`ReadOnlySourceBackend`, `local_source_backend`) | *exists*, reuse |
| Skill: `semgrep-upload-scan` (rule pack, 8 rules, CWE-434, 78, 22, 862, 918; the scan script; all Semgrep calls) | [`skills/semgrep-upload-scan/`](../skills/semgrep-upload-scan/SKILL.md) | **done** (built for this project) |
| Skills: `application-discovery`, `django-security`, `security-report` | `nextgen/scripts/exercise-01a/skills/`, `nextgen/scripts/extras/exercise-23/skills/` | *exists*, reuse |
| Skill: `file-upload-review` (verification checklist, §5.3) | `skills/file-upload-review/SKILL.md` | **new** |
| Custom tool: `scan_uploads` (bounded Semgrep wrapper, §6) | `workflow/tools.py`, loads the skill script | **done** |
| Stage contracts (§5) | `workflow/contracts.py` | **new** |
| Orchestrator and run record | `workflow/run_workflow.py` | **new** |

Paths without a `nextgen/` prefix are in this repository. `nextgen/` is the course repository, checked out next to this one.

## 4. Lessons from Exercise 08 built into the design

These came from debugging the Exercise 08 runs and are written into every stage instruction and check:

1. **Define "complete" explicitly.** Without it, models mark correct work `incomplete` when anything is unknown. Each stage states when its status is `complete`, and unknowns go to a list without changing the status.
2. **Supplied assumptions are facts; code outside the repository is not missing evidence** (Django internals, the database, the deployment).
3. **Cite only what this stage read.** Python rejects any citation not covered by a successful tool read in the same stage (`unsupported_reference`). The verifier never inherits citations from earlier stages.
4. **Read related files together.** Instructions ask for the route file, the view and its helpers in one tool turn, so the stage fits its call limit.
5. **Record the raw final message of every stage**, not only the error name. Exercise 08 reports dropped it, which made `incomplete_stage` impossible to diagnose without a debug wrapper.
6. **Hosted reasoning models are slow.** Use the 120 s client timeout and keep stages small.

## 5. Stages

### 5.1 Stage 1 · Discovery (DeepAgents, model)

| | |
| --- | --- |
| Job | Map every route that leads to upload handling, with the full path, the view, the storage helpers it calls, and the relevant settings. |
| Agent | `create_deep_agent` with the `sast_scope` read-only backend rooted at a copy of the VTM checkout that holds only `taskManager/` (`source_paths` in `config.py`; `chatbot/` and `mcp_server/` are out of scope), tools `ls`, `read_file`, `glob`, `grep`; skills `application-discovery` and `django-security` mounted at `/skills/`. |
| Input | Task text, the repository root and `ROOT_URLCONF`. No pre-selected files: the agent explores the application itself (a project requirement). |
| Limits (Python) | ≤ 8 model calls, ≤ 30 tool calls, ≤ 420 s (raised from 6 / 16 / 180 s after the first real run ran out of tool calls before reading the views). The harness tells the model its remaining budget each turn. A turn that asks for more calls than remain runs none of them; the model gets one answer turn without tools, and the record sets `budget_overrun` (counted in metrics). |
| Output | `UploadInventory` |

```python
class UploadEntryPoint(StrictModel):
    id: str                          # "EP-1"
    full_path: str                   # "/taskManager/<project_id>/upload/"
    methods: list[str]               # ["POST"]
    view: str                        # "taskManager.views.upload"
    input_kind: Literal["multipart_file", "url_fetch", "other"]
    route_evidence: list[SourceRef]  # each include() hop and the route line
    handler_evidence: list[SourceRef]
    storage_helpers: list[str]       # ["taskManager.misc.store_uploaded_file"]
    auth_controls: list[Observation] # login_required, membership checks, ...

class UploadInventory(StrictModel):
    status: Literal["complete", "incomplete"]
    entry_points: list[UploadEntryPoint]
    settings: list[Observation]      # MEDIA_ROOT, MEDIA_URL, static(MEDIA_URL, ...), upload handlers
    missing_information: list[str]
```

**Status rule in the instruction:** `complete` when every view that reads `request.FILES` or stores a fetched file has been traced to a route or listed in `missing_information` as unrouted.

**Python checks:** schema; every `SourceRef` covered by a successful read in this stage; at least one entry point or an explicit "no upload handling found" with `grep` evidence.

### 5.2 Stage 2 · Semgrep scan (deterministic tool, no model)

| | |
| --- | --- |
| Job | Find upload vulnerabilities with Semgrep and attach each one to a discovered entry point. No route mapping. |
| Runs | The rule tests, then the upload rule pack through the `semgrep-upload-scan` skill, once, on the **files stage 1 reported**: each entry point's handler and route files, the modules of its view, storage helpers and forms, and the files cited in `settings`. Nothing else is scanned. |
| Input | The inventory as a model, dict, JSON file or raw model text. Parsed leniently: unusable references become `warnings`, not failures (see the skill). |
| Output | `ScanCandidates` |

```python
class ScanCandidate(StrictModel):
    id: str                          # "C-1"
    entry_point_id: str | None       # "EP-1"; None if in a scanned file but outside every entry point
    rule_id: str                     # "django-upload-client-controlled-filename"
    severity: Literal["ERROR", "WARNING", "INFO"]
    message: str
    location: SourceRef
    related: list[SourceRef]         # e.g. the helper findings in misc.py for this view

class ScanCandidates(StrictModel):
    candidates: list[ScanCandidate]
    scanned_files: list[str]         # repository-relative files Semgrep scanned
    warnings: list[str]              # inventory references that could not be used
    scan_errors: int
    rules_sha256: str
    semgrep_version: str
```

**Joining:** a finding belongs to an entry point when its file:line is inside that entry point's view (or handler evidence), then a helper it lists, then a form class it lists (`UploadEntryPoint.forms`, optional). A form shared by several entry points yields one candidate per entry point. Configuration findings get `entry_point_id: null`. A finding in a scanned file that no entry point reaches (for example another function in the same module) is kept with `entry_point_id: null` and still verified.

**Consequence:** stage 2 depends on stage 1. A route or helper that discovery does not report is never scanned, so discovery recall (§9.2) bounds the whole workflow's recall.

**Python checks:** the rule tests pass before the run (`semgrep --test`, else `rules_failed`); the output validates as `ScanCandidates`; every candidate has a location. Per-file Semgrep errors (e.g. a file that does not parse) are counted in `scan_errors` and copied to `warnings`; they do not stop the run. A missing Semgrep, a timeout or an empty scope does (`semgrep_missing`, `semgrep_error`, `timeout`, `empty_scope`).

### 5.3 Stage 3 · Verification (DeepAgents, one bounded task per candidate group)

| | |
| --- | --- |
| Job | Validate stage 2's candidates so only true positives reach the report: independently re-read the code for one entry point and its candidates and decide each one, for the CWE of the rule that found it: `supported`, `rejected` or `unresolved`. |
| Agent | Same read-only backend and tools as stage 1, plus `scan_uploads` restricted to rerunning the pack on one file. Skills: `file-upload-review`, `semgrep-upload-scan` and `django-security`. |
| Grouping | One task per entry point (all its candidates together), so the agent reads the view and helpers once. Config-only candidates go with the entry point they affect. |
| Limits (Python) | Per task: ≤ 3 model calls, ≤ 8 tool calls, ≤ 130 s. Per run: ≤ 6 tasks. |
| Output | `VerificationArtifact`: Exercise 08's `Decision` rules (one per candidate, plus a `cwe` Python sets), and `related_observations` for issues outside the five CWEs. Stage 4 receives only the supported decisions (`true_positives.json`). |

The `Decision` contract keeps Exercise 08's rules (a settled decision must cite evidence, a `supported` decision has no unresolved assumptions, an `unresolved` decision names what is unknown) and adds `cwe`, which Python sets from the candidate's rule metadata so the model cannot relabel a finding.

**`file-upload-review` skill:** for each candidate, trace the client input to the candidate's sink, then look for the control that would stop it for that CWE. The skill has a table of effective and ineffective controls per CWE (for example an extension allow-list for CWE-434, `basename` for CWE-22, an argument list instead of a shell for CWE-78, the download view's membership check for CWE-862, a host allow-list for CWE-918). Supported = client-controlled input reaches the sink with no effective control, with the entry, the candidate line and the sink cited. Rejected = a cited effective control, a server-generated value or an unreachable path. Unresolved = a file that could not be read, named.

**Python checks (`workflow/stages/verification.py`):** schema; exactly one decision per candidate ID in the task (else the task fails); every citation covered by a read **in this task** (independent re-read); each decision's `cwe` set from the candidate's rule; a `supported` decision that does not cite the candidate's location becomes `unresolved` and the task record lists it under `downgraded`; groups beyond the sixth get a `skipped` task record. `true_positives()` then keeps only the supported decisions for stage 4.

### 5.4 Stage 4 · Reporting (DeepAgents, one read-only decision tool)

Details in [REPORTING.md](REPORTING.md).

| | |
| --- | --- |
| Job | Turn the true positives into the course [security assessment](https://github.com/absoluteappsec/nextgen/blob/main/docs/final-group-project/TEMPLATES.md#security-assessment) format. |
| Agent | Bounded DeepAgents agent with no source access. Tool `get_verified_decisions`: a read-only snapshot of this run's supported decisions (≤ 64 IDs, 64 KiB). Skill: `verified-security-report`. Input: entry points, the catalog of supported decisions, related observations. |
| Limits | ≤ 2 model calls, ≤ 1 tool call, ≤ 120 s. |
| Output | `Report` JSON (findings with title, CWE, severity, endpoint, evidence, prerequisites, impact, remediation); Python renders `report.md` with the findings and the full decision ledger, including rejected and unresolved decisions. |

**Python checks:** every supported decision is reported exactly once and was read through the tool; each finding's CWE is in scope and equals its decisions' CWE; evidence references are copied from the decisions, not new. If this stage fails, Python renders a plain table from the decisions so the run still produces a report.

## 6. Custom tool · `scan_uploads`

A LangChain tool wrapping Semgrep. The model chooses *which files*; Python decides everything else.

| Limit (enforced in Python) | Value |
| --- | --- |
| Rule files | Fixed: `skills/semgrep-upload-scan/rules/`. The model cannot pass a config. |
| Targets | Relative paths resolved inside the VTM root; `..`, absolute paths and symlinks out of the root are rejected (`outside_scope`). Only `.py` files. ≤ 6 files per call. |
| Execution | `subprocess.run([...], shell=False, timeout=60)`, `--metrics=off`, no network rules, no autofix. |
| Budget | Stage 2: 2 calls (by Python). Stage 3: ≤ 1 call per task. |
| Result | Findings as numbered, size-limited JSON (rule, file, line, message). Treated as data, never as instructions. |
| Record | Every call logged with arguments, status, error category, duration. |

## 7. Security boundaries

- **Read-only source.** The `sast_scope` backend denies write, edit, delete and upload; the agent's only writable area is in-memory `/scratch/`.
- **No shell, no network tools.** The agents cannot run commands. Semgrep is called only through `scan_uploads` with fixed arguments. `fetch_url_tool.py` and VTM's MCP server are never used.
- **Untrusted content.** Source code, comments, rule messages and tool output are data. VTM is intentionally vulnerable and may contain text aimed at models.
- **Secrets.** API keys stay in `.env`; the run record stores configuration names, never values.
- **Limits live in Python** (`StagePolicy`, tool wrappers), not in prompts.

## 8. Run record

One JSON file per run in `nextgen/scripts/exercise-00a/results/final-project/<run-id>.json` (the project's required, git-ignored output location):

```json
{
  "run_id": "...", "started_at": "...", "vtm_sha": "...",
  "configuration": {"model": "...", "timeout_seconds": 120, "instructions_sha256": "...",
                    "skills_sha256": {"file-upload-review": "..."}, "rules_sha256": "..."},
  "stages": [
    {"stage": "discovery", "status": "complete", "error": null, "seconds": 0.0,
     "model_invocations": 0, "tool_requests": [], "turn_usage": [],
     "final_message": "<raw text>", "artifact": {}}
  ],
  "verification_tasks": [{"entry_point_id": "EP-1", "status": "...", "decisions": []}],
  "report_path": "...", "metrics": {}
}
```

## 9. Evaluation plan

### 9.1 Answer key (draft, to be confirmed by reading the code)

| ID | Expected | Location | Notes |
| --- | --- | --- | --- |
| K1 | **vulnerable** | `/taskManager/<project_id>/upload/`, file branch · `views.py:280-282` → `misc.py:14-31` | Extension from the client's file name, base name from `POST['name']`, no allow-list; stored under `MEDIA_ROOT`, served by the app (`urls.py:41`). |
| K2 | **vulnerable** | `/taskManager/profile/<user_id>`, `views.py:820-821` → `misc.py:33-51` | `request.FILES['picture'].name` stored unchanged. |
| K3 | **vulnerable** | `/taskManager/<project_id>/upload/`, URL branch · `views.py:262-273` → `misc.py:53-63` | Name and extension from the client; the only check is `"image" in` the remote server's `Content-Type`, which the attacker controls. Semgrep misses this one (known false negative); a good test of discovery and verification. |
| S1 | **safe** (no upload) | `/api/files/` · `serializers.py:146` | `FileViewSet` is a `ReadOnlyModelViewSet`; looks like a file endpoint but accepts no upload. Discovery should not list it, or verification should reject it. |

Related observations we expect but do not score: SSRF in the URL branch (CWE-918), command injection through `os.system("mv ...")` with the file name (CWE-78), and the IDOR on `profile_by_id` (any user can update another user's profile, including the picture).

### 9.2 Metrics (numerator/denominator, undefined left undefined)

| Stage | Metric |
| --- | --- |
| Discovery | Route recall vs. the answer key (it bounds end-to-end recall, since stage 2 scans only what discovery reports); citation validity |
| Scan | Candidate recall per key item; candidates per entry point |
| Verification | Supported-and-correct on K1–K3; rejected-or-absent on S1; precision and recall of `supported`; `unresolved` count; citation validity |
| End to end | Key items reported as supported findings; false findings in the report |
| Failures | By type: `incomplete_stage`, `invalid_output`, `unsupported_reference`, tool rejection (`outside_scope`, budget), timeout |
| Cost | Model calls, tool calls, tokens, seconds per stage |

### 9.3 Baseline and one change

- **Baseline:** the design above, 3 runs (Exercise 08 showed single runs are unreliable).
- **Candidate changes (pick one, keep everything else fixed):**
  1. Verification **without** vs. **with** the `file-upload-review` skill (measures the skill).
  2. Verification given Semgrep's candidate locations vs. given only the entry point (measures whether the tool helps or anchors the model).
  3. A tighter verification instruction for weak checks (`"image" in content_type`), aimed at K3.
- **Acceptance:** K1 and K2 supported in every run (regression gate, as in Exercise 22); no supported finding on S1; no increase in `unsupported_reference`.

### 9.4 Known limitations

The answer key is small (3 + 1) and written by us from the same code the workflow reads. The instructions will be tuned on VTM, so the same cases are development data; there is no held-out application. Semgrep's free engine does not follow data across files, which is why stage 2 joins findings to routes in Python. Static evidence establishes "statically supported", not "runtime observed".

## 10. Implementation plan

1. ~~Copy the rule packs into this repository~~ (done: `skills/semgrep-upload-scan/rules/`, tests passing).
2. ~~Write `contracts.py` (§5) and `tools.py` (`scan_uploads`) with unit tests for the scope checks (`..`, absolute path, symlink, non-`.py`, budget)~~ (done: stage 2 implemented, `tests/test_scan.py`).
3. Write the `file-upload-review` skill (§5.3) and validate it with `python scripts/exercise-01a/skill_eval.py validate-skills`-style checks.
4. ~~Build `run_workflow.py` and a bounded-stage harness adapted from Exercise 08, tested offline with a scripted model~~ (done: `workflow/`, `tests/`). Each stage owner then replaces the baseline prompt or stub for their stage.
5. One live run with a single entry point, then the full baseline (3 runs), then the chosen change (3 runs).
6. Fill in the security assessment and engineering retrospective templates from the run records.

**Budget per run (upper bound):** discovery 8 + verification 6 × 3 + reporting 2 = **28 model calls**; 3 runs × 2 configurations ≈ 170 calls.
