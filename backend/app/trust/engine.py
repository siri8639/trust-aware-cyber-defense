"""The trust engine (design: "Trust scoring methodology"). Deterministic and pure.

    T = 100 * sum_{i in A} w_i f_i / sum_{i in A} w_i        C = sum_{i in A} w_i

A is the set of factors with data. A factor without data stays null and is listed as
missing with its reason; it is never replaced by a guess. The function reads no clock
and uses no randomness: the same inputs and weight set always give the same score,
factors and explanation text. Confidence is not yet quantified and is reported as such.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

FACTORS = ("source_reliability", "detection_confidence", "historical_detector_precision", "source_reputation",
           "agent_consensus", "evidence_quality", "information_freshness")
LABELS = {"source_reliability": "Source reliability", "detection_confidence": "Detection confidence",
          "historical_detector_precision": "Historical detector precision", "source_reputation": "Source reputation",
          "agent_consensus": "Agent consensus", "evidence_quality": "Evidence quality",
          "information_freshness": "Information freshness"}
SUM_TOLERANCE = 1e-6


class WeightSetError(ValueError):
    """The weight set is invalid; the message says why."""


class WeightSet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: str = Field(min_length=1, max_length=50)
    weights: dict[str, float]

    @field_validator("weights", mode="before")
    @classmethod
    def _check(cls, value: Any) -> dict[str, float]:
        if not isinstance(value, dict):
            raise WeightSetError("weights must be a mapping of factor name to number")
        unknown, missing = set(value) - set(FACTORS), set(FACTORS) - set(value)
        if unknown or missing:
            raise WeightSetError(f"weights must name exactly the seven factors (unknown: {sorted(unknown)}, "
                                 f"missing: {sorted(missing)})")
        for name, weight in value.items():
            if isinstance(weight, bool) or not isinstance(weight, int | float) or not math.isfinite(weight):
                raise WeightSetError(f"weight for {name} is not a number")
            if weight < 0:
                raise WeightSetError(f"weight for {name} is negative ({weight})")
        total = sum(value.values())
        if abs(total - 1.0) > SUM_TOLERANCE:
            raise WeightSetError(f"weights sum to {total:.6f}, not 1 (tolerance 1e-6); they are never rescaled")
        return {name: float(value[name]) for name in FACTORS}


class FactorValue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    value: float | None = Field(default=None, ge=0, le=1)
    basis: dict[str, Any] = Field(default_factory=dict)
    missing_reason: str | None = None

    @model_validator(mode="after")
    def _reason(self) -> FactorValue:
        if self.value is None and not self.missing_reason:
            raise ValueError("a missing factor needs a reason")
        return self


class TrustInputs(BaseModel):
    """Everything the engine needs, already measured. Flags from the inputs are passed through."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    factors: dict[str, FactorValue]
    input_flags: list[str] = Field(default_factory=list)  # unknown_source, conflicting_evidence, stale_intel ...

    @field_validator("factors")
    @classmethod
    def _all(cls, value: dict[str, FactorValue]) -> dict[str, FactorValue]:
        if set(value) != set(FACTORS):
            raise ValueError("inputs must give all seven factors (null ones with a reason)")
        for always in ("detection_confidence", "evidence_quality"):
            if value[always].value is None:
                raise ValueError(f"{always} is always present")
        return value


class Thresholds(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    insufficient_coverage: float = 0.6
    low_detection_confidence: float = 0.5
    unreliable_source: float = 0.4
    band_high: float = 75
    band_medium: float = 50
    band_low: float = 25


class TrustResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    trust_score: float = Field(ge=0, le=100)
    coverage: float = Field(ge=0, le=1)
    band: str
    confidence_status: str = "not_quantified"
    factors: dict[str, float | None]
    missing: dict[str, str]
    flags: list[str]
    factor_basis: dict[str, Any]
    weight_set_version: str
    explanation: str
    input_hash: str


def input_hash(inputs: TrustInputs, weights: WeightSet) -> str:
    payload = {"inputs": inputs.model_dump(mode="json"), "weights": weights.model_dump(mode="json")}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def band_for(score: float, t: Thresholds) -> str:
    if score >= t.band_high:
        return "high"
    if score >= t.band_medium:
        return "medium"
    if score >= t.band_low:
        return "low"
    return "very_low"


def evaluate(inputs: TrustInputs, weights: WeightSet, thresholds: Thresholds | None = None) -> TrustResult:
    t = thresholds or Thresholds()
    available = [f for f in FACTORS if inputs.factors[f].value is not None]
    coverage_raw = math.fsum(weights.weights[f] for f in available)
    weighted = math.fsum(weights.weights[f] * inputs.factors[f].value for f in available)  # type: ignore[operator]
    score = 0.0 if coverage_raw == 0 else 100.0 * weighted / coverage_raw
    score = min(100.0, max(0.0, score))  # guards rounding only; the formula already stays in range
    coverage = round(min(1.0, coverage_raw), 6)
    score = round(score, 2)

    flags = list(dict.fromkeys(inputs.input_flags))
    if coverage < t.insufficient_coverage:
        flags.append("insufficient_evidence")
    dc = inputs.factors["detection_confidence"].value
    if dc is not None and dc < t.low_detection_confidence and "low_detection_confidence" not in flags:
        flags.append("low_detection_confidence")
    reliability = inputs.factors["source_reliability"].value
    if reliability is not None and reliability < t.unreliable_source:
        flags.append("unreliable_source")
    flags = sorted(dict.fromkeys(flags))

    missing = {f: inputs.factors[f].missing_reason or "" for f in FACTORS if inputs.factors[f].value is None}
    band = band_for(score, t)
    lines = [f"Trust score {score:.2f} ({band.replace('_', ' ')}), coverage {coverage:.2f}, "
             f"confidence not yet quantified. Weight set {weights.version}."]
    for name in FACTORS:
        factor = inputs.factors[name]
        weight = weights.weights[name]
        if factor.value is None:
            lines.append(f"- {LABELS[name]} (weight {weight:.2f}): no data - {factor.missing_reason}.")
        else:
            lines.append(f"- {LABELS[name]} (weight {weight:.2f}): {factor.value:.4f}.")
    if flags:
        lines.append("Flags: " + ", ".join(flags) + ".")
    return TrustResult(
        trust_score=score, coverage=coverage, band=band,
        factors={f: inputs.factors[f].value for f in FACTORS}, missing=missing, flags=flags,
        factor_basis={f: {"value": inputs.factors[f].value, "weight": weights.weights[f],
                          "basis": inputs.factors[f].basis, "missing_reason": inputs.factors[f].missing_reason}
                      for f in FACTORS},
        weight_set_version=weights.version, explanation="\n".join(lines),
        input_hash=input_hash(inputs, weights))
