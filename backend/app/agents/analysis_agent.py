"""Agent 3: Threat Analysis and Intelligence (design: "Agents", row 3).

Input: one alert. Output: ThreatAssessment.
  - Indicators: the alert's addresses (and up to 10 DDoS sources) and any CVE ids in
    the signature text. Internal addresses are listed but never sent to a provider.
  - Findings: VirusTotal and OTX per external address, NVD per CVE; each with provider,
    mode (live, cached, mock), fetch time, age and staleness, or "unavailable" with the reason.
  - Reputation: the mean of the findings that count for trust (live or cached data, or
    mock data on demo alerts) about the alert's external addresses. None when there are none.
  - ATT&CK techniques from the category mapping, each with its basis.
  - Severity adjustment: one level more when intel that counts confirms that an internal
    host is talking to known malware infrastructure (design: "Severity"). Applied to the alert
    once and recorded in its severity basis.
  - Conflicts (providers disagreeing, or intel calling the suspect clean) and missing items.
"""

from __future__ import annotations

import re
import uuid
from typing import Any, ClassVar

import httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import Settings
from app.detection.scoring import SEVERITY_ORDER
from app.graph.projection import GraphStore, GraphUnavailable
from app.intel.config import IntelConfig, IntelConfigError, load_intel_config
from app.intel.schemas import (CveInfo, Indicator, IntelFinding, SeverityAdjustment, TechniqueMapping,
                               ThreatAssessment)
from app.intel.service import address_policy, build_providers, lookup, make_http_client
from app.models import Alert
from app.models.enums import AttackCategory

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
MAX_SAMPLE_SOURCES = 10
POSITIVE = ("malicious", "suspicious")


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: int = Field(ge=1)


def map_techniques(config: IntelConfig, category: AttackCategory, *, source_internal: bool | None,
                   service: str | None) -> list[TechniqueMapping]:
    mapping = config.attack.categories.get(category)
    if mapping is None:
        return []
    result: list[TechniqueMapping] = []
    basis = f"category mapping in intel.yaml v{config.version} (provisional)"
    for technique in mapping.any:
        result.append(TechniqueMapping(**technique.model_dump(), basis=basis))
    if source_internal is True:
        result += [TechniqueMapping(**t.model_dump(), basis=f"{basis}; the source is an internal host")
                   for t in mapping.internal_source]
    elif source_internal is False:
        result += [TechniqueMapping(**t.model_dump(), basis=f"{basis}; the source is outside the network")
                   for t in mapping.external_source]
    if service and service in mapping.services:
        result += [TechniqueMapping(**t.model_dump(), basis=f"{basis}; service {service}")
                   for t in mapping.services[service]]
    unique: dict[str, TechniqueMapping] = {}
    for technique in result:
        unique.setdefault(technique.id, technique)
    return list(unique.values())


class ThreatAnalysisAgent(BaseAgent[AnalysisRequest, ThreatAssessment]):
    name: ClassVar[str] = "threat_analysis"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = AnalysisRequest
    output_model: ClassVar[type[BaseModel]] = ThreatAssessment

    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None,
                 graph: GraphStore | None = None) -> None:
        super().__init__()
        self.settings = settings
        self.transport = transport
        self.graph = graph

    def evidence_refs(self, data: AnalysisRequest, output: ThreatAssessment | None) -> list[str]:
        return [f"alert:{data.alert_id}"]

    def run(self, data: AnalysisRequest, session: Session, execution_id: uuid.UUID) -> ThreatAssessment:
        alert = session.get(Alert, data.alert_id)
        if alert is None:
            raise AgentError(f"alert {data.alert_id} does not exist")
        try:
            config = load_intel_config()
        except IntelConfigError as error:
            raise AgentError(str(error)) from None
        evidence = alert.evidence or {}
        data_mode = evidence.get("data_mode")
        entity = evidence.get("entity") or {}
        measurement = evidence.get("measurement") or {}

        indicators: list[Indicator] = []
        findings: list[IntelFinding] = []
        missing: list[str] = []
        with make_http_client(self.settings, self.transport) as client:
            slots = build_providers(self.settings, config, client)
            addresses = [(entity.get("source_ip"), "source"), (entity.get("destination_ip"), "destination")]
            addresses += [(ip, "sample_source") for ip in (measurement.get("sample_sources") or [])[:MAX_SAMPLE_SOURCES]]
            seen: set[str] = set()
            for value, role in addresses:
                if not value or value in seen:
                    continue
                seen.add(value)
                internal, may_query_live, reason = address_policy(value)
                indicators.append(Indicator(value=value, type="ip", role=role, internal=internal,
                                            looked_up=reason is None, reason=reason))
                if reason is not None:
                    continue
                for name in ("virustotal", "otx"):
                    findings.append(lookup(session, config, slots[name], value, "ip", data_mode,
                                           allow_live=may_query_live))

            cves: list[CveInfo] = []
            text = " ".join(str(measurement.get(k, "")) for k in ("signature", "description"))
            for cve_id in sorted({m.upper() for m in CVE_PATTERN.findall(text)})[:10]:
                indicators.append(Indicator(value=cve_id, type="cve", role="signature", looked_up=True))
                finding = lookup(session, config, slots["nvd"], cve_id, "cve", data_mode)
                cves.append(CveInfo(id=cve_id, source="detector signature text", finding=finding))

        external = {i.value for i in indicators if i.type == "ip" and not i.internal}
        counting = [f for f in findings if f.counts_for_trust and f.indicator in external and f.reputation is not None]
        reputation = round(sum(f.reputation for f in counting) / len(counting), 4) if counting else None  # type: ignore[misc]
        reputation_basis: dict[str, Any] = {
            "aggregation": "mean of provider reputations that count for trust, over the alert's external addresses",
            "values": [{"provider": f.provider, "indicator": f.indicator, "reputation": f.reputation,
                        "mode": f.mode.value if f.mode else None, "stale": f.stale} for f in counting],
            "provisional": True, "table_version": config.version}

        for finding in findings:
            if finding.status != "ok":
                missing.append(f"{finding.provider} for {finding.indicator}: {finding.status} ({finding.reason})")
            elif finding.reputation is None:
                missing.append(f"{finding.provider} for {finding.indicator}: provider has no data")
            elif not finding.counts_for_trust:
                missing.append(f"{finding.provider} for {finding.indicator}: mock data, not used outside demo mode")
        for indicator in indicators:
            if indicator.internal:
                missing.append(f"{indicator.value}: internal address, not looked up")
        if reputation is None:
            missing.append("source reputation: no intel that counts for trust")
        if not cves:
            missing.append("no CVE referenced by the alert")

        conflicts = self._conflicts(findings, external)
        try:
            category = AttackCategory(alert.attack_type)
        except ValueError:
            category = AttackCategory.OTHER
        source_ip = entity.get("source_ip")
        source_internal = address_policy(source_ip)[0] if source_ip else None
        techniques = map_techniques(config, category, source_internal=source_internal, service=entity.get("service"))

        adjustment = self._severity_adjustment(alert, indicators, findings, execution_id)
        graph_history = self._graph_history(sorted(external)[:3], alert.id)
        if graph_history["status"] == "unavailable":
            missing.append("graph history: Neo4j unavailable (degraded mode)")
        return ThreatAssessment(alert_id=alert.id, data_mode=data_mode, indicators=indicators, findings=findings,
                                reputation=reputation, reputation_basis=reputation_basis, techniques=techniques,
                                cves=cves, severity_adjustment=adjustment, conflicts=conflicts, missing=missing,
                                intel_config_version=config.version, intel_config_sha256=config.file_sha256,
                                graph_history=graph_history)

    def _graph_history(self, addresses: list[str], alert_id: int) -> dict[str, Any]:
        if self.graph is None:
            return {"status": "not_configured"}
        try:
            return {"status": "ok", "addresses": [self.graph.ip_history(a, exclude_alert=alert_id) for a in addresses]}
        except GraphUnavailable as error:
            return {"status": "unavailable", "reason": str(error)}

    @staticmethod
    def _conflicts(findings: list[IntelFinding], external: set[str]) -> list[str]:
        conflicts = []
        for indicator in sorted(external):
            verdicts = {f.provider: f.verdict for f in findings if f.indicator == indicator and f.status == "ok"
                        and f.verdict in (*POSITIVE, "clean")}
            if any(v in POSITIVE for v in verdicts.values()) and "clean" in verdicts.values():
                conflicts.append(f"providers disagree about {indicator}: "
                                 + ", ".join(f"{p}={v}" for p, v in sorted(verdicts.items())))
            elif verdicts and set(verdicts.values()) == {"clean"}:
                conflicts.append(f"intel reports {indicator} as clean, which contradicts the alert")
        return conflicts

    def _severity_adjustment(self, alert: Alert, indicators: list[Indicator], findings: list[IntelFinding],
                             execution_id: uuid.UUID) -> SeverityAdjustment | None:
        # The internal host must be the initiator, talking to an external destination that intel
        # (counting for trust) reports as malicious and malware-related.
        source = next((i for i in indicators if i.role == "source"), None)
        destination = next((i for i in indicators if i.role == "destination"), None)
        if source is None or destination is None or not source.internal or destination.internal:
            return None
        confirmed = [f for f in findings if f.indicator == destination.value and f.counts_for_trust
                     and f.verdict == "malicious" and f.malware_related]
        if not confirmed:
            return None
        basis = dict(alert.severity_basis or {})
        if basis.get("intel_escalation"):
            return None  # applied by an earlier assessment
        current = alert.severity
        level = min(SEVERITY_ORDER.index(current) + 1, len(SEVERITY_ORDER) - 1)
        new = SEVERITY_ORDER[level]
        if new == current:
            return None  # already critical
        reason = (f"intel confirms an internal host is talking to known malware infrastructure "
                  f"({', '.join(sorted({f.indicator + ' via ' + f.provider for f in confirmed}))})")
        basis["escalations"] = [*basis.get("escalations", []), reason]
        basis["not_yet_applied"] = [n for n in basis.get("not_yet_applied", []) if "intelligence" not in n]
        basis["intel_escalation"] = {"execution_id": str(execution_id), "from": current.value, "to": new.value}
        alert.severity_basis = basis
        alert.severity = new
        return SeverityAdjustment(from_severity=current, to_severity=new, reason=reason)
