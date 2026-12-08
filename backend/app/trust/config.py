"""Loads app/trust/trust.yaml (or TRUST_CONFIG_FILE) and keeps trust_weight_sets in step with it.

- Invalid weights stop the backend at startup with the reason (design: trust test case 10).
- A weight-set version is immutable once stored: the same version with different weights
  is refused, never overwritten. A new version becomes the active one.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import TrustWeightSet
from app.trust.engine import Thresholds, WeightSet

TRUST_FILE = Path(__file__).with_name("trust.yaml")


class TrustConfigError(Exception):
    """The trust settings are invalid; the message is safe to show."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EvidenceQuality(_Strict):
    completeness: float = Field(ge=0, le=1)
    observations: float = Field(ge=0, le=1)
    raw_retained: float = Field(ge=0, le=1)
    required_fields: tuple[str, ...] = Field(min_length=1)

    @field_validator("raw_retained")
    @classmethod
    def _sum(cls, value: float, info: Any) -> float:
        total = info.data.get("completeness", 0) + info.data.get("observations", 0) + value
        if abs(total - 1) > 1e-6:
            raise ValueError(f"evidence_quality sub-weights must sum to 1 (they sum to {total})")
        return value


class Freshness(_Strict):
    event_half_life_hours: float = Field(gt=0)
    intel_half_life_hours: float = Field(gt=0)


class Bands(_Strict):
    high: float = Field(gt=0, le=100)
    medium: float = Field(gt=0, le=100)
    low: float = Field(gt=0, le=100)


class Limits(_Strict):
    insufficient_coverage: float = Field(gt=0, le=1)
    low_detection_confidence: float = Field(ge=0, le=1)
    unreliable_source: float = Field(ge=0, le=1)


class HistoricalPrecision(_Strict):
    min_verified_outcomes: int = Field(ge=1)


class TrustConfig(_Strict):
    version: str
    weights: dict[str, Any]
    source_reliability: dict[str, float]
    historical_precision: HistoricalPrecision
    evidence_quality: EvidenceQuality
    freshness: Freshness
    bands: Bands
    thresholds: Limits
    file_sha256: str = ""

    @field_validator("source_reliability")
    @classmethod
    def _priors(cls, value: dict[str, float]) -> dict[str, float]:
        for key, prior in value.items():
            if "/" not in key or not 0 <= prior <= 1:
                raise ValueError(f"source_reliability entry {key!r}: needs '<detector>/<source>' and a value in 0..1")
        return value

    def weight_set(self) -> WeightSet:
        return WeightSet(version=self.version, weights=self.weights)

    def limits(self) -> Thresholds:
        return Thresholds(insufficient_coverage=self.thresholds.insufficient_coverage,
                          low_detection_confidence=self.thresholds.low_detection_confidence,
                          unreliable_source=self.thresholds.unreliable_source, band_high=self.bands.high,
                          band_medium=self.bands.medium, band_low=self.bands.low)


def load_trust_config(path: Path | None = None) -> TrustConfig:
    path = path or TRUST_FILE
    try:
        data = path.read_bytes()
        parsed = yaml.safe_load(data)
    except OSError as error:
        raise TrustConfigError(f"cannot read {path.name}: {type(error).__name__}") from None
    except yaml.YAMLError:
        raise TrustConfigError(f"{path.name} is not valid YAML") from None
    if not isinstance(parsed, dict):
        raise TrustConfigError(f"{path.name} must be a mapping")
    try:
        config = TrustConfig(**parsed, file_sha256=hashlib.sha256(data).hexdigest())
        config.weight_set()  # validates the weights
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'weights'}: {e['msg']}" for e in error.errors()[:10])
        raise TrustConfigError(f"invalid {path.name}: {problems}") from None
    return config


def sync_weight_set(session: Session, config: TrustConfig) -> TrustWeightSet:
    """Make the file's weight set the active row. The caller commits."""
    weights = config.weight_set().weights
    row = session.scalars(select(TrustWeightSet).where(TrustWeightSet.version == config.version)).one_or_none()
    if row is not None:
        if {k: float(v) for k, v in row.weights.items()} != weights:
            raise TrustConfigError(f"weight set {config.version} already exists with different weights; "
                                   "a used version cannot change. Give the new weights a new version.")
    else:
        row = TrustWeightSet(version=config.version, weights=weights, is_active=False)
        session.add(row)
        session.flush()
    if not row.is_active:
        session.execute(update(TrustWeightSet).where(TrustWeightSet.id != row.id).values(is_active=False))
        row.is_active = True
    return row
