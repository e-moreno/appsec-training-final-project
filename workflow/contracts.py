"""Stage handoff formats. Every stage output is validated against one of these before the next
stage starts. Extra fields are rejected, so change a contract here before changing a prompt.

File references use paths relative to the target repository root (e.g. "taskManager/views.py")
and inclusive 1-based line numbers.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, PositiveInt, StringConstraints, model_validator

NonBlank = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Status = Literal["complete", "incomplete"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceRef(StrictModel):
    file: NonBlank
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


# ---- Stage 1 · Discovery -------------------------------------------------------------------------

class UploadEntryPoint(StrictModel):
    id: Annotated[str, StringConstraints(pattern=r"^EP-\d+$")]
    full_path: NonBlank                      # "/taskManager/<project_id>/upload/"
    methods: list[NonBlank]                  # ["POST"]
    view: NonBlank                           # "taskManager.views.upload"
    input_kind: Literal["multipart_file", "url_fetch", "other"]
    route_evidence: list[SourceRef] = Field(min_length=1)   # each include() hop and the route line
    handler_evidence: list[SourceRef] = Field(min_length=1)
    storage_helpers: list[NonBlank]          # ["taskManager.misc.store_uploaded_file"]
    auth_controls: list[Observation]
    forms: list[NonBlank] = Field(default_factory=list)   # ["taskManager.forms.ProjectFileForm"]


class UploadInventory(StrictModel):
    status: Status
    entry_points: list[UploadEntryPoint]
    settings: list[Observation]              # MEDIA_ROOT, MEDIA_URL, static(MEDIA_URL, ...)
    missing_information: list[NonBlank]

    @model_validator(mode="after")
    def unique_ids(self):
        ids = [item.id for item in self.entry_points]
        if len(ids) != len(set(ids)):
            raise ValueError("Entry point IDs must be unique")
        return self


# ---- Stage 2 · Semgrep scan ----------------------------------------------------------------------

class ScanCandidate(StrictModel):
    id: Annotated[str, StringConstraints(pattern=r"^C-\d+$")]
    # None when the finding is in a file discovery reported but outside every entry point's view
    # and storage helpers (e.g. another function in the same module). Still verified.
    entry_point_id: str | None
    rule_id: NonBlank
    severity: Literal["ERROR", "WARNING", "INFO"]
    message: NonBlank
    location: SourceRef
    related: list[SourceRef] = Field(default_factory=list)


class ScanCandidates(StrictModel):
    candidates: list[ScanCandidate]
    scanned_files: list[NonBlank]            # repository-relative files Semgrep scanned
    warnings: list[NonBlank]                 # discovery references that could not be used, etc.
    scan_errors: int = Field(ge=0)
    rules_sha256: NonBlank
    semgrep_version: NonBlank


# ---- Stage 3 · Verification (same Decision rules as Exercise 08) ---------------------------------

class Decision(StrictModel):
    candidate_id: NonBlank
    # Set by Python from the candidate's Semgrep rule (stage 3), never by the model: the CWE this
    # decision confirms or rejects. Reporting must use it for the finding.
    cwe: Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]*$")] | None = None
    outcome: Literal["supported", "rejected", "unresolved"]
    explanation: NonBlank
    evidence: list[SourceRef]
    unresolved_assumptions: list[NonBlank]

    @model_validator(mode="after")
    def consistent(self):
        if self.outcome == "unresolved" and not self.unresolved_assumptions:
            raise ValueError("An unresolved decision must identify what is unknown")
        if self.outcome != "unresolved" and not self.evidence:
            raise ValueError("A settled decision must cite evidence")
        if self.outcome == "supported" and self.unresolved_assumptions:
            raise ValueError("A supported decision cannot have unresolved assumptions")
        return self


class RelatedObservation(StrictModel):
    """Issues seen on the upload path that are outside config.SCOPE_CWES (for example SQL injection or
    IDOR). In-scope weaknesses are decisions, not observations. Not scored."""
    cwe: Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]*$")]
    description: NonBlank
    evidence: list[SourceRef] = Field(min_length=1)


class VerificationArtifact(StrictModel):
    status: Status
    decisions: list[Decision]
    related_observations: list[RelatedObservation]


# ---- Stage 4 · Reporting -------------------------------------------------------------------------

class ReportFinding(StrictModel):
    id: NonBlank
    decision_ids: list[NonBlank] = Field(min_length=1)   # candidate IDs this finding is based on
    title: NonBlank
    cwe: Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]*$")]
    severity: Literal["critical", "high", "medium", "low", "informational"]
    endpoint: NonBlank
    evidence: list[SourceRef] = Field(min_length=1)
    prerequisites: NonBlank
    impact: NonBlank
    remediation: NonBlank


class Report(StrictModel):
    status: Status
    summary: NonBlank
    findings: list[ReportFinding]
    limitations: list[NonBlank]


CONTRACTS = {
    "discovery": UploadInventory,
    "scan": ScanCandidates,
    "verification": VerificationArtifact,
    "reporting": Report,
}


def source_refs(value) -> list[SourceRef]:
    """Every SourceRef anywhere inside a contract instance (for citation checks)."""
    if isinstance(value, SourceRef):
        return [value]
    if isinstance(value, BaseModel):
        return [ref for name in type(value).model_fields for ref in source_refs(getattr(value, name))]
    if isinstance(value, (list, tuple)):
        return [ref for item in value for ref in source_refs(item)]
    return []
