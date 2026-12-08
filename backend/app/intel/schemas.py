"""Threat Analysis contracts (design: Agents table, row 3).

ThreatAssessment: indicators, intel findings with provider, mode, fetch time and
staleness, ATT&CK techniques with mapping basis, CVEs, severity adjustment, conflicts
and missing items. A provider that could not answer appears as an `unavailable`
finding with the reason; nothing is filled in for it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import IntelMode, Severity

Verdict = Literal["malicious", "suspicious", "clean", "no_data"]
FindingStatus = Literal["ok", "unavailable", "not_queried"]


class Indicator(BaseModel):
    model_config = ConfigDict(extra="forbid")
    value: str
    type: Literal["ip", "cve"]
    role: str  # source, destination, sample_source, signature
    internal: bool = False
    looked_up: bool
    reason: str | None = None  # why it was not looked up


class IntelFinding(BaseModel):
    """One provider's answer for one indicator."""

    model_config = ConfigDict(extra="forbid")
    provider: str
    indicator: str
    status: FindingStatus
    reason: str | None = None              # for unavailable / not_queried
    mode: IntelMode | None = None          # live, cached or mock
    verdict: Verdict | None = None
    reputation: float | None = Field(default=None, ge=0, le=1)  # None: the provider had no data
    malware_related: bool = False
    fetched_at: datetime | None = None
    expires_at: datetime | None = None
    stale: bool = False
    age_seconds: float | None = None
    counts_for_trust: bool = False         # mock outside demo mode never counts
    details: dict[str, Any] = Field(default_factory=dict)  # bounded summary, never the raw response


class TechniqueMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    name: str
    tactic: str
    basis: str


class CveInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    source: str  # where the id came from (e.g. Suricata signature text)
    finding: IntelFinding


class SeverityAdjustment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_severity: Severity
    to_severity: Severity
    reason: str


class ThreatAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: int
    data_mode: str | None
    indicators: list[Indicator]
    findings: list[IntelFinding]
    reputation: float | None = Field(default=None, ge=0, le=1)
    reputation_basis: dict[str, Any]
    techniques: list[TechniqueMapping]
    cves: list[CveInfo]
    severity_adjustment: SeverityAdjustment | None
    conflicts: list[str]
    missing: list[str]
    intel_config_version: str
    intel_config_sha256: str
    # Indicators already linked to the alert's external addresses in the knowledge graph (design: Neo4j).
    graph_history: dict[str, Any] = Field(default_factory=lambda: {"status": "not_queried"})
