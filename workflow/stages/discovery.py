"""Stage 1 · Discovery (DeepAgents).

Explores the target from scratch with read-only file tools and maps every route that leads to upload
handling, plus storage and serving. Output: contracts.UploadInventory.

The prompt (prompts/discovery.md) is generic and names no target files or bugs. The budget comes from
config.STAGES["discovery"] and is passed in the task, so the prompt never hard-codes numbers.

Recall cross-check (outside the agent): skills/upload-discovery-sweep/ runs Semgrep site-finding rules
over the whole repository and lists hits in files the inventory never cites.

TODO:
  * Block answer keys in the backend (AGENTS.md, CLAUDE.md, mcp_server/expected_verdicts.json); today
    only the prompt asks the agent not to read them.
  * Post-check from the record: every core sweep term was grepped and every URLconf was read.
"""

from ..config import STAGES
from ..contracts import UploadInventory
from ..harness import run_agent_stage
from . import RunContext

SETTINGS = STAGES["discovery"]


def run(ctx: RunContext):
    payload = {
        "assignment": "Find every place a file, file content or filename enters this Django application, "
                      "and trace each to storage and serving.",
        "repository_root": "/",
        "root_urlconf": ctx.settings.root_urlconf,
        "budget": {
            "tool_calls": SETTINGS.limits.tool_calls,
            "model_turns": SETTINGS.limits.model_calls,
            "note": "Your last turn has no tools. Issue several tool calls per turn.",
        },
    }
    return run_agent_stage(
        "discovery", SETTINGS, UploadInventory,
        model=ctx.model, repo_dir=ctx.repo_dir, payload=payload,
    )
