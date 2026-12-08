"""Detection API (design: API table, "Detection /detection": run, list alerts, statistics).

  POST /detection/run          run the Threat Detection Agent over jobs or a time range   Analyst
  GET  /detection/alerts       list alerts (filters, pagination)                          Viewer (masked)
  GET  /detection/alerts/{id}  one alert with its bases, measurement and evidence refs    Viewer (masked)
  GET  /detection/statistics   counts by category, severity, method, detector and status Viewer

Viewers see internal addresses partly masked, as on /events.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.detection_agent import DetectionRequest, ThreatDetectionAgent
from app.api.deps import ROLE_RANK, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.models import Alert, User
from app.models.enums import AlertStatus, AttackCategory, DetectionMethod, Severity, UserRole
from app.schemas.messages import AgentMessage
from app.schemas.monitoring import mask_ip, mask_values
from app.services.audit import append_audit

router = APIRouter(prefix="/detection", tags=["detection"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)


class AlertOut(BaseModel):
    id: int
    created_at: datetime
    status: AlertStatus
    category: AttackCategory
    severity: Severity
    severity_basis: dict[str, Any]
    detection_confidence: float
    confidence_basis: dict[str, Any]
    method: DetectionMethod
    detection_source: str
    detector_id: str
    detector_version: str
    rule_id: str | None
    rule_version: str | None
    model_version_id: int | None
    execution_id: str | None
    data_mode: str | None
    entity: dict[str, Any]
    window_start: str | None
    window_end: str | None
    measurement: dict[str, Any]
    event_count: int
    evidence_root_count: int
    event_ids: list[int] | None = None
    evidence_root_ids: list[str] | None = None
    masked: bool

    @classmethod
    def from_alert(cls, alert: Alert, *, mask: bool, detail: bool) -> AlertOut:
        evidence = alert.evidence or {}
        entity = dict(evidence.get("entity") or {})
        measurement = dict(evidence.get("measurement") or {})
        if mask:
            entity = {k: mask_ip(v) if k.endswith("_ip") else v for k, v in entity.items()}
            measurement = mask_values(measurement)
        return cls(
            id=alert.id, created_at=alert.created_at, status=alert.status, category=alert.attack_type,
            severity=alert.severity, severity_basis=alert.severity_basis,
            detection_confidence=float(alert.detection_confidence), confidence_basis=alert.confidence_basis,
            method=alert.detection_method, detection_source=alert.detection_source, detector_id=alert.detector_id,
            detector_version=alert.detector_version, rule_id=alert.rule_id, rule_version=alert.rule_version,
            model_version_id=alert.model_version_id,
            execution_id=str(alert.execution_id) if alert.execution_id else None,
            data_mode=evidence.get("data_mode"), entity=entity, window_start=evidence.get("window_start"),
            window_end=evidence.get("window_end"), measurement=measurement,
            event_count=int(evidence.get("event_count") or 0),
            evidence_root_count=int(evidence.get("evidence_root_count") or len(alert.evidence_root_ids)),
            event_ids=evidence.get("event_ids") if detail else None,
            evidence_root_ids=list(alert.evidence_root_ids) if detail else None, masked=mask)


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


def _mask(user: User) -> bool:
    return ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST]


@router.post("/run", response_model=AgentMessage)
def run_detection(request: DetectionRequest, user: User = Depends(analyst), db: Session = Depends(get_db),
                  settings: Settings = Depends(get_settings_dep)) -> AgentMessage:
    """Runs synchronously. The response is the agent's message: status, per-detector results and alert ids.

    A run whose detectors did not all succeed has `payload.complete = false`: it is not a clean result.
    """
    scope = f"jobs:{','.join(map(str, request.job_ids))}" if request.job_ids else \
        f"range:{request.since:%Y-%m-%dT%H:%M:%S}/{request.until:%Y-%m-%dT%H:%M:%S}"  # type: ignore[union-attr]
    message = ThreatDetectionAgent(settings).execute(request, db, input_reference=f"{request.data_mode.value}|{scope}"[:255])
    append_audit(db, action="detection.run", user_id=user.id, entity_type="agent_execution",
                 entity_id=str(message.execution_id),
                 details={"status": message.status, "data_mode": request.data_mode.value, "scope": scope[:200],
                          "alerts_created": message.payload.get("alerts_created"),
                          "complete": message.payload.get("complete"), "error": message.error})
    db.commit()
    return message


@router.get("/alerts", response_model=AlertPage)
def list_alerts(
    category: AttackCategory | None = None,
    severity: Severity | None = None,
    method: DetectionMethod | None = None,
    status: AlertStatus | None = None,
    detector_id: str | None = Query(default=None, max_length=100),
    data_mode: str | None = Query(default=None, max_length=20),
    min_confidence: float | None = Query(default=None, ge=0, le=1),
    execution_id: str | None = Query(default=None, max_length=36),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(viewer),
    db: Session = Depends(get_db),
) -> AlertPage:
    query = select(Alert)
    if category:
        query = query.where(Alert.attack_type == category)
    if severity:
        query = query.where(Alert.severity == severity)
    if method:
        query = query.where(Alert.detection_method == method)
    if status:
        query = query.where(Alert.status == status)
    if detector_id:
        query = query.where(Alert.detector_id == detector_id)
    if data_mode:
        query = query.where(Alert.evidence["data_mode"].astext == data_mode)
    if min_confidence is not None:
        query = query.where(Alert.detection_confidence >= min_confidence)
    if execution_id:
        try:
            query = query.where(Alert.execution_id == uuid.UUID(execution_id))
        except ValueError:
            raise AppError(422, "invalid_execution_id", "'execution_id' is not a valid UUID") from None
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    alerts = db.scalars(query.order_by(Alert.id.desc()).limit(limit).offset(offset)).all()
    mask = _mask(user)
    return AlertPage(items=[AlertOut.from_alert(a, mask=mask, detail=False) for a in alerts], total=total,
                     limit=limit, offset=offset)


@router.get("/alerts/{alert_id}", response_model=AlertOut)
def get_alert(alert_id: int, user: User = Depends(viewer), db: Session = Depends(get_db)) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise AppError(404, "alert_not_found", "alert not found")
    return AlertOut.from_alert(alert, mask=_mask(user), detail=True)


@router.get("/statistics")
def statistics(user: User = Depends(viewer), db: Session = Depends(get_db)) -> dict[str, Any]:
    def grouped(column: Any) -> dict[str, int]:
        return {str(getattr(k, "value", k)): n for k, n in db.execute(select(column, func.count()).group_by(column))}

    return {"total": db.scalar(select(func.count()).select_from(Alert)) or 0,
            "by_category": grouped(Alert.attack_type), "by_severity": grouped(Alert.severity),
            "by_method": grouped(Alert.detection_method), "by_detector": grouped(Alert.detector_id),
            "by_status": grouped(Alert.status),
            "note": "counts of stored alerts; detection confidence and severity are provisional until Phase 6"}
