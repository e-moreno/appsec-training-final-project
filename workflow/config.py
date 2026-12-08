"""Run settings and per-stage limits. Change limits here, not in prompts."""

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]

DEFAULT_MODEL = "deepseek-v4.1-flash-1017"
DEFAULT_TIMEOUT_SECONDS = 120


@dataclass(frozen=True)
class StageLimits:
    model_calls: int
    tool_calls: int
    seconds: float


@dataclass(frozen=True)
class StageSettings:
    limits: StageLimits
    # Read-only file tools the agent may use. Empty means a model-only stage.
    tools: tuple[str, ...] = ()
    # Skill names: course skills (workflow/course.py) or folders in this repo's skills/.
    skills: tuple[str, ...] = ()
    prompt: str | None = None  # file in prompts/


FILE_TOOLS = ("ls", "read_file", "glob", "grep")

STAGES = {
    "discovery": StageSettings(
        limits=StageLimits(model_calls=6, tool_calls=16, seconds=180),
        tools=FILE_TOOLS,
        skills=("application-discovery", "django-security"),
        prompt="discovery.md",
    ),
    # Stage 2 is deterministic. Its limits apply to the scan_uploads tool, not to a model.
    "scan": StageSettings(limits=StageLimits(model_calls=0, tool_calls=2, seconds=120),
                          skills=("semgrep-upload-scan",)),
    "verification": StageSettings(
        limits=StageLimits(model_calls=3, tool_calls=8, seconds=130),
        tools=FILE_TOOLS + ("scan_uploads",),
        skills=("file-upload-review", "semgrep-upload-scan", "django-security"),
        prompt="verification.md",
    ),
    "reporting": StageSettings(
        limits=StageLimits(model_calls=2, tool_calls=0, seconds=120),
        skills=("security-report",),
        prompt="reporting.md",
    ),
}

# Files in the target that list its known vulnerabilities. Agents never see them, or they could copy
# answers instead of finding them (fixtures/ground-truth/file-upload-answer-key.md). Paths relative to
# the target root; .git is also left out.
HIDDEN_FROM_AGENTS = ("AGENTS.md", "mcp_server/expected_verdicts.json")

MAX_VERIFICATION_TASKS = 6
RECURSION_LIMIT = 40


@dataclass
class RunSettings:
    vtm_dir: Path = field(default_factory=lambda: Path(os.getenv("VTM_DIR", PROJECT_DIR.parent / "vtm")).resolve())
    model: str = field(default_factory=lambda: os.getenv("WORKFLOW_MODEL", DEFAULT_MODEL))
    output_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "WORKFLOW_OUTPUT_DIR",
        PROJECT_DIR.parent / "nextgen" / "scripts" / "exercise-00a" / "results" / "final-project",
    )).resolve())
    root_urlconf: str = "taskManager.urls"
