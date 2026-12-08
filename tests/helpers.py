"""Scripted models and a tiny fake target repository, so tests run offline with no API calls."""

import json
import tempfile
from pathlib import Path

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage
from pydantic import Field

import workflow.course  # noqa: F401  (puts the course on sys.path; fails clearly if it is missing)


class ScriptedModel(FakeMessagesListChatModel):
    """Returns the given messages in order and records which tools each turn was offered and what it saw."""
    offered: list[list[str]] = Field(default_factory=list)
    seen: list[list] = Field(default_factory=list)

    def _generate(self, messages, *args, **kwargs):
        self.seen.append(list(messages))
        return super()._generate(messages, *args, **kwargs)

    def bind_tools(self, tools, **kwargs):
        self.offered.append([getattr(tool, "name", None) or tool.get("name") for tool in tools])
        return self


def tool_calls(*calls):
    return AIMessage(content="", tool_calls=[
        {"name": name, "args": args, "id": f"call-{index}", "type": "tool_call"}
        for index, (name, args) in enumerate(calls)
    ])


def reply(data):
    return AIMessage(content=json.dumps(data), response_metadata={"finish_reason": "stop"})


VIEWS = """from django.contrib.auth.decorators import login_required


@login_required
def upload(request):
    name = request.FILES["file"].name
    store_uploaded_file(name, request.FILES["file"])
"""


def fake_repo():
    folder = Path(tempfile.mkdtemp(prefix="fake-target-"))
    (folder / "app").mkdir()
    (folder / "manage.py").write_text("# fake\n")
    (folder / "app" / "views.py").write_text(VIEWS)
    (folder / "app" / "urls.py").write_text("urlpatterns = [path('upload/', views.upload)]\n")
    return folder


def inventory(cite_line=5):
    ref = {"file": "app/views.py", "start_line": cite_line, "end_line": cite_line}
    return {
        "status": "complete",
        "entry_points": [{
            "id": "EP-1", "full_path": "/upload/", "methods": ["POST"], "view": "app.views.upload",
            "input_kind": "multipart_file", "route_evidence": [ref], "handler_evidence": [ref],
            "storage_helpers": ["app.views.store_uploaded_file"], "auth_controls": [],
        }],
        "settings": [], "missing_information": [],
    }
