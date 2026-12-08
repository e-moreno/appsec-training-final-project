"""Stage contracts. Evidence references use stable artifact IDs and inclusive lines."""

from typing import Annotated, Literal

from pydantic import Field, PositiveInt, model_validator

from evaluation import NonBlank, StrictModel


class SourceRef(StrictModel):
    artifact: NonBlank
    start_line: PositiveInt
    end_line: PositiveInt

    @model_validator(mode="after")
    def ordered(self):
        if self.end_line < self.start_line:
            raise ValueError("Source range is reversed")
        return self


class Observation(StrictModel):
    description: NonBlank
    source: SourceRef


class ContextArtifact(StrictModel):
    status: Literal["complete", "incomplete"]
    entry_points: list[Observation]
    source_artifacts: list[SourceRef] = Field(max_length=4)
    security_controls: list[Observation]
    ownership_relationships: list[Observation]
    missing_information: list[NonBlank]


class Check(StrictModel):
    name: NonBlank
    applicability: Literal["applies", "not_applicable", "unknown"]
    reason: NonBlank


class Candidate(StrictModel):
    id: NonBlank
    cwe: Annotated[str, Field(pattern=r"^CWE-[1-9][0-9]*$")]
    behavior: Literal["missing_object_authorization", "missing_operation_authorization",
                      "missing_authentication", "client_controlled_ownership", "other_access_control"]
    location: SourceRef
    observation: NonBlank
    evidence: list[SourceRef] = Field(min_length=1)
    assumptions: list[NonBlank]


class AnalysisArtifact(StrictModel):
    status: Literal["complete", "incomplete"]
    checks: list[Check] = Field(min_length=1)
    candidates: list[Candidate] = Field(max_length=6)
    unresolved_questions: list[NonBlank]

    @model_validator(mode="after")
    def unique_ids(self):
        if len({item.id for item in self.candidates}) != len(self.candidates):
            raise ValueError("Candidate identifiers must be unique")
        return self


class Decision(StrictModel):
    candidate_id: NonBlank
    outcome: Literal["supported", "rejected", "unresolved"]
    explanation: NonBlank
    evidence: list[SourceRef]
    unresolved_assumptions: list[NonBlank]

    @model_validator(mode="after")
    def require_explanation(self):
        if self.outcome == "unresolved" and not self.unresolved_assumptions:
            raise ValueError("An unresolved decision must identify what is unknown")
        if self.outcome != "unresolved" and not self.evidence:
            raise ValueError("A settled decision must cite evidence")
        if self.outcome == "supported" and self.unresolved_assumptions:
            raise ValueError("A supported decision cannot have unresolved assumptions")
        return self


class ValidationArtifact(StrictModel):
    status: Literal["complete", "incomplete"]
    decisions: list[Decision]
