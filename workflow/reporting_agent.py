"""Bounded Stage 4 agent: read decisions, then submit Report JSON."""

import json
from time import perf_counter

from deepagents import create_deep_agent
from deepagents.backends import StateBackend
from deepagents.middleware.filesystem import FilesystemMiddleware
from langgraph.errors import GraphRecursionError

from .config import RECURSION_LIMIT, STAGES
from .contracts import Report
from .harness import (
    BoundedStage, StageFailure, SummarizationMiddleware, final_message, finish,
    load_prompt, new_record, parse_artifact, skill_path,
)


def run_reporting_agent(model, payload, decision_tool):
    settings = STAGES["reporting"]
    record = new_record("reporting")
    started = perf_counter()
    try:
        skill = (skill_path("verified-security-report") / "SKILL.md").read_text(encoding="utf-8")
        prompt = load_prompt(settings, Report) + "\n\nReporting method:\n" + skill
        backend = StateBackend()
        agent = create_deep_agent(
            model=model, tools=[decision_tool], backend=backend, system_prompt=prompt,
            middleware=[
                FilesystemMiddleware(backend=backend, tools=["read_file"]),
                SummarizationMiddleware(), BoundedStage(record, settings, started),
            ],
        )
        state = agent.invoke(
            {"messages": [("human", json.dumps(payload, ensure_ascii=False))]},
            config={"recursion_limit": RECURSION_LIMIT, "max_concurrency": 1},
        )
        message = final_message(state.get("messages", []))
        record["final_message"] = message.text if message is not None else None
        report = parse_artifact(Report, message)
        return report, finish(record, started, artifact=report)
    except StageFailure as exc:
        return None, finish(record, started, error=exc.category, details=exc.details)
    except GraphRecursionError:
        return None, finish(record, started, error="graph_limit")
    except Exception as exc:
        return None, finish(record, started, error="execution_failure",
                            details={"exception_type": type(exc).__name__, "message": str(exc)[:500]})
