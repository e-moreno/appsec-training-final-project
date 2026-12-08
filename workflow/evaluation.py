"""Provider-independent inputs, response validation, and binary scoring.

Start with evaluate_case() for one attempt and calculate_metrics() for a
group of attempts. The same functions work with Ollama and test doubles.
"""

import json
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from time import perf_counter
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)


NonBlank = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Outcome = Literal["TP", "TN", "FP", "FN", "invalid_response", "execution_failure"]
TokenUsage = dict[str, int | dict[str, int]]
TOKEN_USAGE_ADAPTER = TypeAdapter(TokenUsage)
# Increment when response validation or scoring semantics change.
EVALUATION_VERSION = 1


class StrictModel(BaseModel):
    # Require the declared types and reject unexpected fields.
    # In particular, the JSON string "false" cannot stand in for a boolean.
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)


class Sample(StrictModel):
    """The code and application assumptions the model can see."""
    source_code: str
    assumptions: NonBlank
    question: NonBlank | None = None
    context: NonBlank | None = None

    @field_validator("source_code")
    @classmethod
    def check_source_code(cls, source_code: str) -> str:
        if not source_code.strip():
            raise ValueError("Source code must not be blank")
        return source_code


class GroundTruth(StrictModel):
    """The reviewed answer and explanation used locally by the evaluator."""
    is_vulnerable: bool
    cwe: Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]*$")] | None
    explanation: NonBlank

    @model_validator(mode="after")
    def check_cwe(self) -> Self:
        if self.is_vulnerable != (self.cwe is not None):
            raise ValueError("A CWE is required for vulnerable cases and null otherwise")
        return self


class Case(StrictModel):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]*$")]
    description: NonBlank
    sample: Sample
    ground_truth: GroundTruth


class Dataset(StrictModel):
    version: NonBlank
    cases: list[Case] = Field(min_length=1)

    @model_validator(mode="after")
    def check_unique_ids(self) -> Self:
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("Case IDs must be unique")
        return self


class Prediction(StrictModel):
    """The model's answer after its JSON and field types have been checked."""
    is_vulnerable: bool
    vulnerability_type: NonBlank | None
    reason: NonBlank

    @model_validator(mode="after")
    def check_category(self) -> Self:
        if self.is_vulnerable != (self.vulnerability_type is not None):
            raise ValueError("A category is required for vulnerable predictions and null otherwise")
        return self


@dataclass(frozen=True)
class ModelResponse:
    """Raw model text and optional diagnostics from a provider or test double."""
    text: str | None
    token_usage: TokenUsage | None = None
    stop_reason: str | None = None


# An adapter receives only the Sample. Ground truth stays with the evaluator.
InvokeModel = Callable[[Sample], ModelResponse | None]


class CaseResult(StrictModel):
    case_id: str
    description: str
    ground_truth: GroundTruth
    prediction: Prediction | None = None
    outcome: Outcome
    execution_seconds: float
    error: dict[str, str] | None = None
    token_usage: TokenUsage | None = None
    stop_reason: str | None = None


def unique_json_object(fields: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in fields:
        if key in result:
            raise ValueError("JSON object contains a duplicate field")
        result[key] = value
    return result


def response_json(response: ModelResponse | None) -> object:
    """Reject incomplete or ambiguous output before validating the task contract."""
    if response is None or not isinstance(response.text, str) or not response.text.strip():
        raise ValueError("Model returned no text")
    if response.stop_reason is not None and not isinstance(response.stop_reason, str):
        raise ValueError("Model returned a non-text stop reason")
    if response.stop_reason not in (None, "end_turn", "stop_sequence"):
        raise ValueError(f"Unexpected model stop reason: {response.stop_reason}")
    return json.loads(response.text, object_pairs_hook=unique_json_object)


def validate_response(response: ModelResponse | None) -> Prediction:
    return Prediction.model_validate(response_json(response))


def classify(predicted: bool, expected: bool) -> Outcome:
    """Score the two booleans. Here, positive means vulnerable."""
    if predicted:
        return "TP" if expected else "FP"
    return "FN" if expected else "TN"


def execution_error_details(exc: Exception) -> dict[str, str]:
    """Preserve the error type and provider code without logging credential details."""
    details = {"type": type(exc).__name__}
    provider_response = getattr(exc, "response", None)
    if isinstance(provider_response, dict):
        provider_error = provider_response.get("Error")
        if isinstance(provider_error, dict) and isinstance(provider_error.get("Code"), str):
            details["provider_code"] = provider_error["Code"]
    return details


def evaluate_case(case: Case, invoke: InvokeModel) -> CaseResult:
    """Call the model, validate its output, and compare its label to ground truth."""
    started = perf_counter()
    prediction = None
    error = None
    response = None
    token_usage = None
    stop_reason = None

    try:
        response = invoke(case.sample)
    except Exception as exc:
        outcome = "execution_failure"
        error = execution_error_details(exc)
    else:
        # A call can succeed while returning an unusable answer. Record that separately.
        if not isinstance(response, ModelResponse):
            response = None
        try:
            prediction = validate_response(response)
        except ValueError as exc:
            outcome = "invalid_response"
            error = {"type": type(exc).__name__, "message": str(exc)}
        else:
            # The category and reason are saved for inspection. Only the label is scored.
            outcome = classify(prediction.is_vulnerable, case.ground_truth.is_vulnerable)

        if response is not None:
            if isinstance(response.stop_reason, str):
                stop_reason = response.stop_reason
            if response.token_usage is not None:
                try:
                    token_usage = TOKEN_USAGE_ADAPTER.validate_python(response.token_usage, strict=True)
                except ValidationError:
                    pass  # Usage is optional and does not affect the classification.

    return CaseResult(
        case_id=case.id,
        description=case.description,
        ground_truth=case.ground_truth,
        prediction=prediction,
        outcome=outcome,
        execution_seconds=perf_counter() - started,
        error=error,
        token_usage=token_usage,
        stop_reason=stop_reason,
    )


def rate(numerator: int, denominator: int) -> dict:
    """Keep the counts visible and represent an undefined rate as None."""
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def calculate_metrics(results: Sequence[CaseResult]) -> dict:
    """Calculate confusion-matrix metrics and coverage from the recorded outcomes."""
    counts = Counter(result.outcome for result in results)
    tp, tn, fp, fn = (counts[outcome] for outcome in ("TP", "TN", "FP", "FN"))
    valid = tp + tn + fp + fn
    # Coverage and successful-and-correct use all attempts, including invalid and failed calls.
    attempted = len(results)
    return {
        "attempted_cases": attempted,
        "classified_cases": valid,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "invalid_responses": counts["invalid_response"],
        "execution_failures": counts["execution_failure"],
        "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn),
        "accuracy": rate(tp + tn, valid),
        "classification_coverage": rate(valid, attempted),
        "successful_and_correct": rate(tp + tn, attempted),
    }


def classification_consistency(runs: Sequence[Sequence[CaseResult]]) -> list[dict]:
    """Compare repeated runs on the same cases in the same order."""
    if len(runs) < 2:
        return []

    case_ids = [result.case_id for result in runs[0]]
    if any([result.case_id for result in run] != case_ids for run in runs[1:]):
        raise ValueError("Repeated runs must use the same cases in the same order")

    consistency = []
    # Each group contains one case's result from every run, in run order.
    for results in zip(*runs, strict=True):
        classifications = [
            result.prediction.is_vulnerable if result.prediction else None
            for result in results
        ]
        valid = [label for label in classifications if label is not None]
        if len(set(valid)) > 1:
            status = "inconsistent"
        elif len(valid) < len(results):
            status = "incomplete"
        else:
            status = "consistent"
        consistency.append({
            "case_id": results[0].case_id,
            "status": status,
            "valid_classifications": len(valid),
            "attempted_runs": len(results),
            "classifications": classifications,
            "outcomes": [result.outcome for result in results],
        })
    return consistency
