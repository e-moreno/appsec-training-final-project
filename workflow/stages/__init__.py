"""One module per stage. Each exposes `run(ctx, ...) -> (artifact | None, record)`.

A stage never raises for an expected failure: it returns `None` and a record whose `error` says why.
The orchestrator (workflow/run_workflow.py) decides whether the run continues.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import RunSettings


@dataclass
class RunContext:
    settings: RunSettings
    model: Any = None                 # LangChain chat model; None for deterministic stages and tests
    run_id: str = "local"
    extra: dict = field(default_factory=dict)

    @property
    def repo_dir(self) -> Path:
        return self.settings.vtm_dir
