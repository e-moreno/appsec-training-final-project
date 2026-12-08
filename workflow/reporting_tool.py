"""Read-only access to the verification snapshot; no repository or network access."""

import json

from langchain_core.tools import tool

from .contracts import VerificationArtifact

MAX_DECISIONS = 64
MAX_RESULT_BYTES = 64 * 1024


def create_decision_tool(verifications: list[VerificationArtifact], accessed: set[str]):
    records = {}
    for verification in verifications:
        for decision in verification.decisions:
            if decision.candidate_id in records:
                raise ValueError(f"Duplicate verification candidate ID: {decision.candidate_id}")
            records[decision.candidate_id] = decision.model_dump(mode="json")

    @tool
    def get_verified_decisions(candidate_ids: list[str]) -> dict:
        """Read verification decisions by exact candidate ID. Returns evidence and uncertainty.

        This is a read-only snapshot, not a source reader or scanner. Request all
        IDs from the task catalog in one call. At most 64 IDs and 64 KiB per result.
        """
        if not candidate_ids or len(candidate_ids) > MAX_DECISIONS:
            return {"status": "error", "error": "Request between 1 and 64 candidate IDs"}
        if len(set(candidate_ids)) != len(candidate_ids):
            return {"status": "error", "error": "Duplicate requested candidate IDs"}
        unknown = [candidate for candidate in candidate_ids if candidate not in records]
        if unknown:
            return {"status": "error", "error": "Unknown candidate IDs", "candidate_ids": unknown}
        result = {"status": "ok", "decisions": [records[candidate] for candidate in candidate_ids]}
        if len(json.dumps(result).encode("utf-8")) > MAX_RESULT_BYTES:
            return {"status": "error", "error": "Verification result exceeds 64 KiB"}
        accessed.update(candidate_ids)
        return result

    return get_verified_decisions
