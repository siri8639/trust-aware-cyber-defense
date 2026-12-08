"""Loads and validates app/intel/intel.yaml (yaml.safe_load only; a bad file is refused with the reason)."""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.models.enums import AttackCategory

INTEL_FILE = Path(__file__).with_name("intel.yaml")
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RatioBand(_Strict):
    min_ratio: float = Field(ge=0, le=1)
    reputation: float = Field(ge=0, le=1)
    verdict: str = Field(pattern="^(malicious|suspicious|clean)$")


class PulseBand(_Strict):
    min_pulses: int = Field(ge=1)
    reputation: float = Field(ge=0, le=1)
    verdict: str = Field(pattern="^(malicious|suspicious)$")


class VirusTotalReputation(_Strict):
    ratio_bands: tuple[RatioBand, ...] = Field(min_length=1)
    min_engines: int = Field(ge=1)

    @field_validator("ratio_bands")
    @classmethod
    def _descending(cls, bands: tuple[RatioBand, ...]) -> tuple[RatioBand, ...]:
        if [b.min_ratio for b in bands] != sorted((b.min_ratio for b in bands), reverse=True) or bands[-1].min_ratio:
            raise ValueError("ratio bands must be in descending order and end with min_ratio 0")
        return bands


class OtxReputation(_Strict):
    pulse_bands: tuple[PulseBand, ...] = Field(min_length=1)
    malware_tags: tuple[str, ...]

    @field_validator("pulse_bands")
    @classmethod
    def _descending(cls, bands: tuple[PulseBand, ...]) -> tuple[PulseBand, ...]:
        if [b.min_pulses for b in bands] != sorted((b.min_pulses for b in bands), reverse=True):
            raise ValueError("pulse bands must be in descending order")
        return bands


class Reputation(_Strict):
    virustotal: VirusTotalReputation
    otx: OtxReputation


class RateLimit(_Strict):
    requests: int = Field(ge=1)
    per_seconds: float = Field(gt=0)


class Technique(_Strict):
    id: str
    name: str
    tactic: str

    @field_validator("id")
    @classmethod
    def _format(cls, value: str) -> str:
        if not TECHNIQUE_ID.match(value):
            raise ValueError(f"'{value}' is not an ATT&CK technique id")
        return value


class CategoryMapping(_Strict):
    any: tuple[Technique, ...] = ()
    external_source: tuple[Technique, ...] = ()
    internal_source: tuple[Technique, ...] = ()
    services: dict[str, tuple[Technique, ...]] = Field(default_factory=dict)


class AttackMapping(_Strict):
    version_note: str
    categories: dict[AttackCategory, CategoryMapping]


class IntelConfig(_Strict):
    version: str = Field(min_length=1, max_length=50)
    reputation: Reputation
    cache_hours: dict[str, float]
    rate_limits: dict[str, RateLimit]
    attack: AttackMapping
    mock_indicators: dict[str, dict[str, dict[str, Any]]]
    file_sha256: str = ""

    @field_validator("cache_hours")
    @classmethod
    def _cache(cls, value: dict[str, float]) -> dict[str, float]:
        missing = {"virustotal", "otx", "nvd"} - set(value)
        if missing or any(v <= 0 for v in value.values()):
            raise ValueError(f"cache_hours needs positive values for virustotal, otx and nvd (missing: {sorted(missing)})")
        return value

    @field_validator("rate_limits")
    @classmethod
    def _limits(cls, value: dict[str, RateLimit]) -> dict[str, RateLimit]:
        missing = {"virustotal", "otx", "nvd", "nvd_with_key"} - set(value)
        if missing:
            raise ValueError(f"rate_limits is missing: {', '.join(sorted(missing))}")
        return value


class IntelConfigError(Exception):
    """The intel settings file is missing or invalid. The message is safe to show."""


def load_intel_config(path: Path | None = None) -> IntelConfig:
    path = path or INTEL_FILE
    try:
        data = path.read_bytes()
        parsed = yaml.safe_load(data)
    except OSError as error:
        raise IntelConfigError(f"cannot read {path.name}: {type(error).__name__}") from None
    except yaml.YAMLError:
        raise IntelConfigError(f"{path.name} is not valid YAML") from None
    if not isinstance(parsed, dict):
        raise IntelConfigError(f"{path.name} must be a mapping")
    try:
        return IntelConfig(**parsed, file_sha256=hashlib.sha256(data).hexdigest())
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()[:10])
        raise IntelConfigError(f"invalid {path.name}: {problems}") from None


@lru_cache(maxsize=2)
def cached_intel_config() -> IntelConfig:
    return load_intel_config()
