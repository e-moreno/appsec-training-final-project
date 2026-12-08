"""Stage 1 · Discovery (DeepAgents). Owner: TBD.

Explores the target with read-only file tools and maps every route that leads to upload handling.
Output: contracts.UploadInventory.

TODO (owner):
  * Tune prompts/discovery.md against the answer key (docs/WORKFLOW_DESIGN.md §9.1).
  * Decide whether to expose the course route inventory script as a tool.
  * Add post-checks beyond the harness (e.g. every view in handler_evidence exists).
"""

from ..config import STAGES
from ..contracts import UploadInventory
from ..harness import run_agent_stage
from . import RunContext


def run(ctx: RunContext):
    payload = {
        "assignment": "Map every route in this Django application that leads to file upload handling.",
        "repository_root": "/",
        "root_urlconf": ctx.settings.root_urlconf,
        "in_scope": "Views that read request.FILES, use upload parsers, or fetch a file to store it; the storage "
                    "helpers they call; MEDIA_ROOT, MEDIA_URL and how media is served.",
    }
    return run_agent_stage(
        "discovery", STAGES["discovery"], UploadInventory,
        model=ctx.model, repo_dir=ctx.repo_dir, payload=payload,
    )
