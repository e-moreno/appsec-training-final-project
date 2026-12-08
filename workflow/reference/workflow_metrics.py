"""Small finding-level evaluator for the two existing access-control cases."""

from retrieval_eval import rate, score_retrieval
from workflow_contracts import SourceRef

OBJECT_AUTHORIZATION = "missing_object_authorization"
INVALID_OUTPUTS = {
    "invalid_output", "incomplete_stage", "missing_context", "unsupported_reference",
    "missing_or_duplicate_decisions", "invalid_tool_turn",
}


def fixture_truth(case):
    # Canonical location for the existing positive Exercise 02 ground truth.
    # Keeping it here keeps the expected location and behavior out of model inputs.
    findings = []
    if case.ground_truth.is_vulnerable:
        findings.append({
            "id": "receipt-object-authorization",
            "cwe": case.ground_truth.cwe,
            "behavior": OBJECT_AUTHORIZATION,
            "artifact": "billing-routes",
            "line": 6,
        })
    return {
        "findings": findings, "relevant_artifacts": case.relevant,
        "is_vulnerable": case.ground_truth.is_vulnerable, "explanation": case.ground_truth.explanation,
    }


def score_findings(candidates, expected):
    matched = set()
    unsupported = []
    duplicates = []
    locations = set()
    for candidate in candidates:
        ref = candidate["location"]
        cwe, behavior = candidate["cwe"], candidate["behavior"]
        key = (cwe, behavior, ref["artifact"], ref["start_line"], ref["end_line"])
        match = next((
            truth["id"] for truth in expected
            if (cwe, behavior, ref["artifact"]) == (truth["cwe"], truth["behavior"], truth["artifact"])
            and ref["start_line"] == ref["end_line"] == truth["line"]
        ), None)
        if key in locations or match in matched:
            duplicates.append(candidate["id"])
        elif match is not None:
            matched.add(match)
        else:
            unsupported.append(candidate["id"])
        locations.add(key)
    missed = [item["id"] for item in expected if item["id"] not in matched]
    tp, fp = len(matched), len(unsupported) + len(duplicates)
    return {
        "matched": sorted(matched), "unsupported": unsupported, "duplicates": duplicates, "missed": missed,
        "precision": rate(tp, tp + fp), "recall": rate(tp, len(expected)),
    }


def score_case(run, truth, catalog):
    artifacts = run["artifacts"]
    context = artifacts.get("context")
    analysis = artifacts.get("analysis")
    validation = artifacts.get("validation")
    candidates = analysis["candidates"] if analysis is not None else None
    final = None
    retained, rejected, unresolved = [], [], []
    if validation is not None:
        for decision in validation["decisions"]:
            outcomes = {"supported": retained, "rejected": rejected, "unresolved": unresolved}
            outcomes[decision["outcome"]].append(decision["candidate_id"])
        final = [item for item in candidates if item["id"] in retained]

    returned = []
    if context is not None:
        refs = [SourceRef.model_validate(item) for item in context["source_artifacts"]]
        for entry in catalog:
            selected = {
                line for item in refs if item.artifact == entry.artifact
                for line in range(item.start_line, item.end_line + 1)
            }
            if all(line in selected for line in range(entry.start_line, entry.end_line + 1)):
                returned.append(entry.artifact)
    # For a workflow without validation, expose candidate scoring only.
    return {
        "context": score_retrieval(returned, truth["relevant_artifacts"]) if context is not None else None,
        "context_artifact_ids": returned,
        "candidate": score_findings(candidates, truth["findings"]) if candidates is not None else None,
        "final": score_findings(final, truth["findings"]) if final is not None else None,
        "retained": retained, "rejected": rejected, "unresolved": unresolved,
    }


def total_usage(stages):
    turns = [usage for stage in stages for usage in stage["turn_usage"]]
    attempts = sum(stage["model_invocations"] for stage in stages)
    # Do not publish full totals if a call failed or omitted token accounting.
    return {
        key: sum(usage[key] for usage in turns)
        for key in ("input_tokens", "output_tokens", "total_tokens")
        if turns and len(turns) == attempts and all(usage and type(usage.get(key)) is int for usage in turns)
    } or None


def aggregate(runs):
    stages = [stage for run in runs for stage in run["stages"]]
    rows = [run for run in runs if "scores" in run]
    outcomes = {}
    for name in ("candidate", "final") if rows else ():
        if name == "final" and all(run["mode"] != "orchestrated" for run in runs):
            continue
        scored = [run["scores"][name] for run in rows if run["scores"][name] is not None]
        true = sum(len(result["matched"]) for result in scored)
        unsupported = sum(len(result["unsupported"]) for result in scored)
        duplicates = sum(len(result["duplicates"]) for result in scored)
        expected = sum(len(run["ground_truth"]["findings"]) for run in rows)
        outcomes[name] = {
            "scored_cases": len(scored), "unsupported": unsupported, "duplicates": duplicates,
            "missed_on_scored_cases": sum(len(result["missed"]) for result in scored),
            "missed_across_all_attempts": expected - true,
            "precision": rate(true, true + unsupported + duplicates),
            "recall_on_scored_cases": rate(true, sum(len(result["matched"]) + len(result["missed"]) for result in scored)),
            "recall_across_all_attempts": rate(true, expected),
        }
    return {
        "completion": rate(sum(run["status"] == "complete" for run in runs), len(runs)),
        "invalid_outputs": sum(run["error"] in INVALID_OUTPUTS for run in runs),
        "execution_failures": sum(run["status"] == "failed" and run["error"] not in INVALID_OUTPUTS for run in runs),
        "model_invocations": sum(stage["model_invocations"] for stage in stages),
        "tool_requests": sum(len(stage["tool_requests"]) + stage["over_budget_requests"] for stage in stages),
        "seconds": sum(run["seconds"] for run in runs),
        "token_usage": total_usage(stages),
        "findings": outcomes,
    }
