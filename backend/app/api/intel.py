"""Intelligence API (design: API table, "Intelligence /intel": investigate indicator, MITRE mapping, CVE lookup).

  POST /intel/assess/{alert_id}       run the Threat Analysis agent on one alert          Analyst
  GET  /intel/assessments/{alert_id}  latest assessment of an alert                       Analyst
  POST /intel/investigate             look up one public IP address (VirusTotal, OTX)      Analyst
  GET  /intel/cve/{cve_id}            NVD lookup for one CVE                               Analyst
  GET  /intel/mitre/{category}        ATT&CK techniques mapped to an alert category        Analyst

Every lookup that may leave the network is audit-logged. Internal addresses are refused:
they are never sent to a provider.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.analysis_agent import AnalysisRequest, ThreatAnalysisAgent, map_techniques
from app.api.deps import get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.intel.config import IntelConfigError, load_intel_config
from app.intel.schemas import IntelFinding, TechniqueMapping
from app.intel.service import address_policy, build_providers, lookup, make_http_client
from app.models import AgentExecution, Alert, User
from app.models.enums import AttackCategory, UserRole
from app.schemas.messages import AgentMessage
from app.services.audit import append_audit

router = APIRouter(prefix="/intel", tags=["intelligence"])
analyst = require_role(UserRole.ANALYST)
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")


class InvestigateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    indicator: str = Field(min_length=2, max_length=45)


class InvestigateResult(BaseModel):
    indicator: str
    findings: list[IntelFinding]
    note: str


def _transport(request: Request) -> Any:
    return getattr(request.app.state, "intel_transport", None)  # tests inject a mocked HTTP transport


def _config() -> Any:
    try:
        return load_intel_config()
    except IntelConfigError as error:
        raise AppError(500, "intel_config_invalid", str(error)) from None


@router.post("/assess/{alert_id}", response_model=AgentMessage)
def assess_alert(alert_id: int, request: Request, user: User = Depends(analyst), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings_dep)) -> AgentMessage:
    if db.get(Alert, alert_id) is None:
        raise AppError(404, "alert_not_found", "alert not found")
    message = ThreatAnalysisAgent(settings, _transport(request), getattr(request.app.state, "graph_store", None)).execute(
        AnalysisRequest(alert_id=alert_id), db, input_reference=f"alert:{alert_id}")
    append_audit(db, action="intel.assess", user_id=user.id, entity_type="alert", entity_id=alert_id,
                 details={"status": message.status, "execution_id": str(message.execution_id), "error": message.error,
                          "severity_adjustment": message.payload.get("severity_adjustment")})
    db.commit()
    return message


@router.get("/assessments/{alert_id}")
def latest_assessment(alert_id: int, _: User = Depends(analyst), db: Session = Depends(get_db)) -> dict[str, Any]:
    execution = db.scalars(select(AgentExecution)
                           .where(AgentExecution.agent_name == "threat_analysis",
                                  AgentExecution.input_reference == f"alert:{alert_id}")
                           .order_by(AgentExecution.id.desc()).limit(1)).first()
    if execution is None or not execution.output:
        raise AppError(404, "assessment_not_found", "this alert has not been assessed")
    return execution.output


@router.post("/investigate", response_model=InvestigateResult)
def investigate(body: InvestigateRequest, request: Request, user: User = Depends(analyst),
                db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)) -> InvestigateResult:
    internal, may_query_live, reason = address_policy(body.indicator.strip())
    if reason is not None:
        raise AppError(422, "indicator_refused", reason)
    config = _config()
    with make_http_client(settings, _transport(request)) as client:
        slots = build_providers(settings, config, client)
        findings = [lookup(db, config, slots[name], body.indicator.strip(), "ip", None, allow_live=may_query_live)
                    for name in ("virustotal", "otx")]
    append_audit(db, action="intel.investigate", user_id=user.id, entity_type="indicator",
                 entity_id=body.indicator.strip(), details={"providers": [f.provider for f in findings]})
    db.commit()
    return InvestigateResult(indicator=body.indicator.strip(), findings=findings,
                             note="mock findings are examples only and never count toward trust outside demo data")


@router.get("/cve/{cve_id}", response_model=IntelFinding)
def cve_lookup(cve_id: str, request: Request, user: User = Depends(analyst), db: Session = Depends(get_db),
               settings: Settings = Depends(get_settings_dep)) -> IntelFinding:
    cve_id = cve_id.upper()
    if not CVE_ID.match(cve_id):
        raise AppError(422, "invalid_cve_id", "expected an id like CVE-2021-44228")
    config = _config()
    with make_http_client(settings, _transport(request)) as client:
        finding = lookup(db, config, build_providers(settings, config, client)["nvd"], cve_id, "cve", None)
    append_audit(db, action="intel.cve_lookup", user_id=user.id, entity_type="cve", entity_id=cve_id,
                 details={"status": finding.status})
    db.commit()
    return finding


@router.get("/mitre/{category}", response_model=list[TechniqueMapping])
def mitre_mapping(category: AttackCategory, source: str | None = None, service: str | None = None,
                  _: User = Depends(analyst)) -> list[TechniqueMapping]:
    """`source=internal|external` selects the scan techniques; `service` adds service-specific ones."""
    if source not in (None, "internal", "external"):
        raise AppError(422, "invalid_source", "source must be 'internal' or 'external'")
    return map_techniques(_config(), category, source_internal=None if source is None else source == "internal",
                          service=service)
