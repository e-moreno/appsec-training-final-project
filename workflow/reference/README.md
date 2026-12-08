# Reference evaluation code (not imported)

These files were copied from the course. They are kept for reference and are **not imported** by the workflow. The live contracts are in `workflow/contracts.py`.

| File | Source | Use in this project |
| --- | --- | --- |
| `workflow_contracts.py` | `scripts/exercise-08/workflow_contracts.py` | Exercise 08 authorisation contracts. Compare its `Decision` validator with `workflow/contracts.py`. Do not import it. |
| `workflow_metrics.py` | `scripts/exercise-08/workflow_metrics.py` | Finding-level scorer (CWE, location, match). Imports `retrieval_eval`, which is not copied, so it does not run. Reuse the matching logic, not the module. |

The shared helpers are in [`workflow/evaluation.py`](../evaluation.py) (rates, `StrictModel`, `NonBlank`, binary scoring).

Ground truth for this project is in [`fixtures/ground-truth/`](../../fixtures/ground-truth/). Scope is **file upload only** (CWE-434 and its upload-path observations). Other classes are not scored.
