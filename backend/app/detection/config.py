"""Loads and validates the detection rule file (app/detection/rules.yaml, or DETECTION_RULES_FILE).

A bad file stops detection with a clear message rather than running with guessed values.
The loaded file's SHA-256 is recorded on every alert with the file version.
"""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.models.enums import AttackCategory, Severity

DEFAULT_RULES_FILE = Path(__file__).with_name("rules.yaml")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ConfidenceParams(_Strict):
    c0: float = Field(gt=0, lt=1)
    h: float = Field(gt=0)
    provisional: bool = True


class WindowRule(_Strict):
    version: str = Field(min_length=1, max_length=50)
    category: AttackCategory
    measurement: str
    window_seconds: float = Field(gt=0, le=86_400)
    threshold: float = Field(gt=0)


class BruteForceRule(WindowRule):
    failure_event_types: tuple[str, ...]
    success_event_types: tuple[str, ...]
    web_failure_status: tuple[int, ...]
    web_login_paths: tuple[str, ...]


class DdosRule(WindowRule):
    per_source_threshold: float = Field(gt=0)


class Rules(_Strict):
    port_scan: WindowRule
    brute_force: BruteForceRule
    dos: WindowRule
    ddos: DdosRule


class SignatureRule(_Strict):
    version: str = Field(min_length=1, max_length=50)
    category: AttackCategory
    prior: float = Field(gt=0, lt=1)
    patterns: tuple[str, ...] = Field(min_length=1)

    @field_validator("patterns")
    @classmethod
    def _compiles(cls, patterns: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in patterns:
            try:
                re.compile(pattern, re.IGNORECASE)
            except re.error as error:
                raise ValueError(f"pattern {pattern!r} does not compile: {error}") from None
        return patterns

    def compiled(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.patterns]


class CategoryMatch(_Strict):
    match: str = Field(min_length=1)
    category: AttackCategory


class SuricataConfig(_Strict):
    version: str
    priority_confidence: dict[int, float]
    category_map: tuple[CategoryMatch, ...]
    default_category: AttackCategory

    @field_validator("priority_confidence")
    @classmethod
    def _range(cls, value: dict[int, float]) -> dict[int, float]:
        if not value or any(not 0 < v < 1 for v in value.values()):
            raise ValueError("each priority must map to a confidence between 0 and 1 (exclusive)")
        return value


class SeverityConfig(_Strict):
    base: dict[AttackCategory, Severity]
    escalations: dict[str, bool]

    @model_validator(mode="after")
    def _complete(self) -> SeverityConfig:
        missing = set(AttackCategory) - set(self.base)
        if missing:
            raise ValueError(f"no base severity for: {', '.join(sorted(m.value for m in missing))}")
        unknown = set(self.escalations) - {"critical_asset", "brute_force_then_success"}
        if unknown:
            raise ValueError(f"unknown escalations: {', '.join(sorted(unknown))}")
        return self


class DetectionConfig(_Strict):
    version: str = Field(min_length=1, max_length=50)
    confidence: ConfidenceParams
    rules: Rules
    signatures: dict[str, SignatureRule]
    suricata: SuricataConfig
    severity: SeverityConfig
    file_sha256: str = ""


class DetectionConfigError(Exception):
    """The rule file is missing or invalid. The message is safe to show."""


def load_detection_config(path: Path | None = None) -> DetectionConfig:
    path = path or DEFAULT_RULES_FILE
    try:
        data = path.read_bytes()
    except OSError as error:
        raise DetectionConfigError(f"cannot read the rule file {path.name}: {type(error).__name__}") from None
    try:
        parsed = yaml.safe_load(data)  # safe_load: no Python objects from the file
    except yaml.YAMLError:
        raise DetectionConfigError(f"the rule file {path.name} is not valid YAML") from None
    if not isinstance(parsed, dict):
        raise DetectionConfigError(f"the rule file {path.name} must be a mapping")
    try:
        return DetectionConfig(**parsed, file_sha256=hashlib.sha256(data).hexdigest())
    except ValidationError as error:
        problems = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors()[:10])
        raise DetectionConfigError(f"invalid rule file {path.name}: {problems}") from None


@lru_cache(maxsize=4)
def cached_detection_config(path: str | None = None) -> DetectionConfig:
    return load_detection_config(Path(path) if path else None)
