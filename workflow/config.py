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
    # Folders of the target the agent can see, relative to its root. Empty means the whole target.
    # Enforced by the harness: only these are copied into the agent's read-only mount.
    source_paths: tuple[str, ...] = ()


FILE_TOOLS = ("ls", "read_file", "glob", "grep")

STAGES = {
    "discovery": StageSettings(
        # Raised from 6/16/180 s: the first real run spent 15 calls on the core sweep and setup reads
        # and failed before reading the views (tool_limit after 3 turns, about 38 s per turn).
        limits=StageLimits(model_calls=8, tool_calls=30, seconds=420),
        tools=FILE_TOOLS,
        skills=("application-discovery", "django-security"),
        prompt="discovery.md",
        source_paths=("taskManager",),  # the assessed app; chatbot/ and mcp_server/ are out of scope
    ),
    # Stage 2 is deterministic. Its limits apply to the scan_uploads tool, not to a model.
    "scan": StageSettings(limits=StageLimits(model_calls=0, tool_calls=2, seconds=120),
                          skills=("semgrep-upload-scan",)),
    "verification": StageSettings(
        limits=StageLimits(model_calls=3, tool_calls=8, seconds=130),
        tools=("read_file", "glob", "grep", "scan_uploads"),  # no ls: the task names every file and line
        skills=("file-upload-review", "semgrep-upload-scan", "django-security"),
        prompt="verification.md",
    ),
    "reporting": StageSettings(
        limits=StageLimits(model_calls=2, tool_calls=1, seconds=120),
        tools=("get_verified_decisions",),
        skills=("verified-security-report",),
        prompt="reporting.md",
    ),
}

# Files in the target that list its known vulnerabilities. Agents never see them, or they could copy
# answers instead of finding them (fixtures/ground-truth/file-upload-answer-key.md). Paths relative to
# the target root; .git is also left out.
HIDDEN_FROM_AGENTS = ("AGENTS.md", "mcp_server/expected_verdicts.json")

# The vulnerability class: file upload and what it leads to. The scan rules, every stage's ground truth
# and the reporting check all use this list (tests/test_verification.py keeps them in sync).
SCOPE_CWES = ("CWE-434", "CWE-22", "CWE-78", "CWE-862", "CWE-918")

MAX_VERIFICATION_TASKS = 6
RECURSION_LIMIT = 40


def default_vtm_dir() -> Path:
    """The vtm submodule (git submodule update --init vtm), else a clone next to this repository."""
    submodule = PROJECT_DIR / "vtm"
    return submodule if (submodule / "manage.py").is_file() else PROJECT_DIR.parent / "vtm"


@dataclass
class RunSettings:
    vtm_dir: Path = field(default_factory=lambda: Path(os.getenv("VTM_DIR", default_vtm_dir())).resolve())
    model: str = field(default_factory=lambda: os.getenv("WORKFLOW_MODEL", DEFAULT_MODEL))
    output_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "WORKFLOW_OUTPUT_DIR",
        PROJECT_DIR.parent / "nextgen" / "scripts" / "exercise-00a" / "results" / "final-project",
    )).resolve())
    root_urlconf: str = "taskManager.urls"
