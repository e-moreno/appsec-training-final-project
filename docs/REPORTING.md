# Stage 4: security reporting

Only the **file-upload reporting stage** is changed. Discovery, Semgrep scanning,
verification, their contracts, and the separate authorization workflow are unchanged.

## Four parts

| Part | File | Job |
| --- | --- | --- |
| Skill | [verified-security-report/SKILL.md](../skills/verified-security-report/SKILL.md) | Reusable reporting method: preserve evidence and uncertainty; do not invent impact. |
| Prompt | [reporting.md](../prompts/reporting.md) | This task's instructions: retrieve decisions, cover supported candidates, return Report JSON. |
| Agent | [reporting_agent.py](../workflow/reporting_agent.py) | Bounded DeepAgents task that reads decisions and drafts the report. |
| Tool | [reporting_tool.py](../workflow/reporting_tool.py) | `get_verified_decisions`: read-only access to the supplied verification snapshot. |

[stages/reporting.py](../workflow/stages/reporting.py) connects these pieces,
checks the report in Python, and renders Markdown. The skill is explicitly loaded
into the system prompt; dynamic skill discovery is not claimed.

```text
Stage 3 verification decisions
    -> Stage 4 agent receives decision IDs and entry-point inventory
    -> get_verified_decisions returns those decisions and citations
    -> agent submits Report JSON
    -> Python validates coverage and evidence
    -> report.json + report.md
```

## Boundaries

- At most **two model calls**, **one tool call**, and **120 seconds** of
  between-call budget checks; the model and existing client timeout are unchanged.
  Synchronous requests cannot be interrupted by these deadline checks.
- The tool accepts exact candidate IDs, with a maximum of 64 IDs and a 64 KiB result.
  Unknown IDs, duplicates, oversized results, and empty requests return explicit errors.
- No source reader, scanner, filesystem, network, shell, or delegation tool is
  offered to the reporting model. The only model-callable tool is
  `get_verified_decisions`.
- The tool does not verify claims again or change decisions. Python keeps a
  record of which decision IDs it actually returned.
- All decisions must be retrieved before accepting a report. A report that skips
  the tool, omits supported decisions, duplicates them, reports rejected/unresolved
  candidates as findings, adds source citations, or promotes another CWE to the
  supported CWE-434 findings is rejected.
- Every finding must cite evidence from each decision it uses. Grouping related
  decisions is allowed, but each supported decision appears exactly once.
- These checks establish structural provenance, not semantic truth. A human
  must still assess wording, severity, endpoint mapping, impact, and remediation.

The two-call ceiling is unchanged from the old reporting stage. The first call
can now read the snapshot and the second submits the report, rather than retrying
a malformed tool-free answer. Actual quality and latency need live evaluation.
For 30-40 students, reporting alone has a ceiling of 60-80 model calls plus
30-40 local snapshot reads per full run; a repeat doubles these numbers.
No new output-token cap or hosted model has been selected.

## What is in report.md?

1. **Executive summary:** supported/rejected/unresolved decision counts and
   an explicit static-only assessment statement.
2. **Supported findings table:** finding ID, title, CWE, severity, endpoint,
   and original evidence references.
3. **Finding details:** prerequisites, potential impact, remediation, evidence,
   and the verification candidate IDs on which the finding depends.
4. **Complete decision ledger:** supported, rejected, and unresolved claims,
   their explanations, and outstanding assumptions. Rejected claims are not
   rewritten as vulnerabilities.
5. **Related observations:** separate, out-of-scope issues from verification.
6. **Limitations and next steps:** missing evidence and suggested follow-up.
7. **Provenance:** links by filename to the run record and input artifacts.

If report generation or validation fails, the existing workflow produces an
explicit **FALLBACK** report with the decisions intact. It does not claim the
agent completed successfully and does not fabricate remediation or severity.
The existing orchestrator returns its non-clean-completion status.

## Run and inspect

Use the existing group-project command from its root:

```console
python -m workflow.run_workflow
```

Stages 1-3 run as before. In the generated run directory, open **report.md**
first, then:

| File | Purpose |
| --- | --- |
| `report.json` | Accepted report data; absent when the report failed validation |
| `decisions.json` | Actual verification input, including rejected/unresolved records |
| `record.json` | Model configuration, prompt/skill hashes, reporting calls, tool outcomes, raw final message, and failures |

This work does not run hosted models or replace existing saved assessments.
Do not treat the authorization workflow's `assessment.md` as the file-upload
report: they have different scopes and answer keys.

## Offline validation

```console
python -m unittest tests.test_reporting tests.test_workflow -v
```

Scripted models test the actual DeepAgents loop without sending source or
decisions to a hosted provider. Checks cover snapshot limits, unknown IDs,
supported-only coverage, duplicate findings, new citations, unauthorized source
reads, bypassing the tool, rich Markdown, and fallback behavior.

## Instructor walkthrough

Show one supported candidate in `decisions.json`, the agent's tool request in
`record.json`, and the corresponding finding in `report.md`. Then show one
rejected or unresolved decision in the ledger. Explain that reporting changes
presentation, not the underlying verification result.

Keep the target, model, inventory, candidates, and decisions fixed when comparing
the old and new reporting stages. Assess coverage, citation provenance, output
validity, impact/remediation quality, calls, latency, and tokens separately.
Offline success does not establish a model-quality improvement.
