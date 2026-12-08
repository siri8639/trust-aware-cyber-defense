"""Alert contract produced by the Threat Detection Agent (design: Agents table, row 2).

Each alert carries: category, detection confidence with its basis, severity with its
basis, method (rule, IDS, ML, anomaly), detector, rule and model versions, evidence
references and evidence root ids. Detection confidence and severity are separate
values; neither is derived from the other.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import AttackCategory, DetectionMethod, Severity

MAX_EVENT_REFS = 1000
MAX_ROOT_IDS = 1000


class AlertEntity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = None
    service: str | None = None


class AlertCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: AttackCategory
    detection_confidence: float = Field(ge=0, le=1)
    confidence_basis: dict[str, Any]
    severity: Severity
    severity_basis: dict[str, Any]
    method: DetectionMethod
    detection_source: str = Field(min_length=1, max_length=100)  # where the evidence came from: pcap, zeek, ...
    detector_id: str = Field(min_length=1, max_length=100)
    detector_version: str = Field(min_length=1, max_length=50)
    rule_id: str | None = Field(default=None, max_length=100)
    rule_version: str | None = Field(default=None, max_length=50)
    model_version_id: int | None = None
    entity: AlertEntity
    window_start: datetime | None = None
    window_end: datetime | None = None
    measurement: dict[str, Any] = Field(default_factory=dict)
    event_ids: list[int] = Field(min_length=1)
    event_count: int = Field(ge=1)
    evidence_root_ids: list[str] = Field(min_length=1)
    evidence_root_count: int = Field(ge=1)
    flags: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self) -> AlertCandidate:
        if "provisional" not in self.confidence_basis or "provisional" not in self.severity_basis:
            raise ValueError("confidence_basis and severity_basis must state whether the value is provisional")
        if self.window_start and self.window_end and self.window_end < self.window_start:
            raise ValueError("window_end is before window_start")
        self.event_ids = sorted(set(self.event_ids))[:MAX_EVENT_REFS]
        self.evidence_root_ids = sorted(set(self.evidence_root_ids))[:MAX_ROOT_IDS]
        return self

    def fingerprint(self) -> str:
        """Identifies the same finding across reruns: detector, rule version, category, entity and window."""
        key = {"detector": self.detector_id, "source": self.detection_source, "rule": self.rule_id, "rule_version": self.rule_version,
               "model": self.model_version_id, "category": self.category.value,
               "entity": self.entity.model_dump(), "window_start": self.window_start.isoformat() if self.window_start else None,
               "window_end": self.window_end.isoformat() if self.window_end else None,
               "roots": self.evidence_root_ids if self.window_start is None else None}
        return hashlib.sha256(json.dumps(key, sort_keys=True, default=str).encode()).hexdigest()
