"""Incident API (design: API table, "Incidents /incidents": create, list, detail, update status, feedback).

  GET   /incidents                         list (filter by status)                Viewer
  GET   /incidents/{id}                    incident, alerts, decisions, actions, feedback  Viewer
  POST  /incidents                         open an incident for an alert          Analyst
  PATCH /incidents/{id}/status             change status                          Analyst
  POST  /incidents/{id}/feedback           verified feedback on one of its alerts Analyst
  POST  /incidents/feedback/{id}/void      void feedback                          Admin
  PATCH /incidents/{id}/legal-hold         exempt from retention                  Admin
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.errors import AppError
from app.database import get_db
from app.models import Alert, AnalystFeedback, Decision, Incident, IncidentAlert, ResponseAction, User
from app.models.enums import FeedbackType, IncidentStatus, UserRole
from app.services.audit import append_audit
from app.knowledge.store import KnowledgeUnavailable
from app.services.incidents import incident_for, record_feedback, void_feedback

router = APIRouter(prefix="/incidents", tags=["incidents"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)
admin = require_role(UserRole.ADMIN)


class CreateIncident(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: int = Field(ge=1)


class StatusChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: IncidentStatus


class FeedbackIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    feedback_type: FeedbackType
    alert_id: int | None = Field(default=None, ge=1)  # default: the incident's primary alert
    comments: str | None = Field(default=None, max_length=2000)


class VoidIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=300)


class LegalHold(BaseModel):
    model_config = ConfigDict(extra="forbid")
    legal_hold: bool


def _get(db: Session, incident_id: int) -> Incident:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise AppError(404, "incident_not_found", "incident not found")
    return incident


def _summary(i: Incident) -> dict[str, Any]:
    return {"id": i.id, "alert_id": i.alert_id, "incident_name": i.incident_name, "attack_type": i.attack_type.value,
            "severity": i.severity.value, "trust_score": float(i.trust_score) if i.trust_score is not None else None,
            "decision": i.decision.value if i.decision else None, "incident_status": i.incident_status.value,
            "legal_hold": i.legal_hold, "created_at": i.created_at, "updated_at": i.updated_at}


def _alert_ids(db: Session, incident: Incident) -> list[int]:
    linked = db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident.id)).all()
    return sorted({incident.alert_id, *linked})


@router.get("")
def list_incidents(status: IncidentStatus | None = None, limit: int = Query(default=50, ge=1, le=200),
                   offset: int = Query(default=0, ge=0), _: User = Depends(viewer),
                   db: Session = Depends(get_db)) -> dict[str, Any]:
    query = select(Incident)
    if status:
        query = query.where(Incident.incident_status == status)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.order_by(Incident.id.desc()).limit(limit).offset(offset)).all()
    return {"items": [_summary(i) for i in items], "total": total, "limit": limit, "offset": offset}


@router.get("/{incident_id}")
def incident_detail(incident_id: int, _: User = Depends(viewer), db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = _get(db, incident_id)
    alert_ids = _alert_ids(db, incident)
    decisions = db.scalars(select(Decision).where(Decision.alert_id.in_(alert_ids)).order_by(Decision.id)).all()
    actions = db.scalars(select(ResponseAction).where(ResponseAction.incident_id == incident.id)
                         .order_by(ResponseAction.id)).all()
    feedback = db.scalars(select(AnalystFeedback).where(AnalystFeedback.alert_id.in_(alert_ids))
                          .order_by(AnalystFeedback.id)).all()
    return {**_summary(incident), "alert_ids": alert_ids,
            "decisions": [{"id": d.id, "alert_id": d.alert_id, "action": d.action.value, "rule_id": d.rule_id,
                           "reasons": d.reasons, "created_at": d.created_at} for d in decisions],
            "actions": [{"id": a.id, "action_type": a.action_type.value, "target": a.target, "mode": a.mode.value,
                         "authorization_status": a.authorization_status.value,
                         "execution_status": a.execution_status.value} for a in actions],
            "feedback": [{"id": f.id, "alert_id": f.alert_id, "feedback_type": f.feedback_type.value,
                          "verified": f.verified, "voided": f.voided, "user_id": f.user_id, "comments": f.comments,
                          "created_at": f.created_at} for f in feedback]}


@router.post("", status_code=201)
def create_incident(body: CreateIncident, user: User = Depends(analyst), db: Session = Depends(get_db)) -> dict[str, Any]:
    alert = db.get(Alert, body.alert_id)
    if alert is None:
        raise AppError(404, "alert_not_found", "alert not found")
    incident = incident_for(db, alert, None, None)
    append_audit(db, action="incident.created", user_id=user.id, entity_type="incident", entity_id=incident.id,
                 details={"alert_id": alert.id})
    db.commit()
    return _summary(incident)


@router.patch("/{incident_id}/status")
def change_status(incident_id: int, body: StatusChange, request: Request, user: User = Depends(analyst),
                  db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = _get(db, incident_id)
    before = incident.incident_status
    incident.incident_status = body.status
    append_audit(db, action="incident.status_changed", user_id=user.id, entity_type="incident", entity_id=incident.id,
                 details={"from": before.value, "to": body.status.value})
    db.commit()
    db.refresh(incident)
    result = _summary(incident)
    if body.status in (IncidentStatus.RESOLVED, IncidentStatus.CLOSED):
        result["memory"] = _remember(request, incident)
    return result


def _incident_text(incident: Incident) -> str:
    return (f"{incident.attack_type.value.replace('_', ' ')} incident: {incident.incident_name}; "
            f"severity {incident.severity.value}; decision {incident.decision.value if incident.decision else 'none'}")


def _remember(request: Request, incident: Incident) -> str:
    """Store a closed incident's summary for similar-incident lookup (design: incident_memory)."""
    try:
        request.app.state.knowledge_store.remember_incident(
            incident.id, _incident_text(incident), {"category": incident.attack_type.value,
                                                    "severity": incident.severity.value,
                                                    "status": incident.incident_status.value})
    except KnowledgeUnavailable as error:
        return f"unavailable: {error}"
    return "stored"


@router.get("/{incident_id}/similar")
def similar(incident_id: int, request: Request, _: User = Depends(viewer), db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = _get(db, incident_id)
    try:
        found = request.app.state.knowledge_store.similar_incidents(_incident_text(incident), exclude=incident.id)
    except KnowledgeUnavailable as error:
        raise AppError(503, "store_unavailable", str(error)) from None
    return {"incident_id": incident.id, "similar": found}


@router.post("/{incident_id}/feedback", status_code=201)
def give_feedback(incident_id: int, body: FeedbackIn, user: User = Depends(analyst),
                  db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = _get(db, incident_id)
    alert_id = body.alert_id or incident.alert_id
    if alert_id not in _alert_ids(db, incident):
        raise AppError(422, "alert_not_in_incident", "that alert does not belong to this incident")
    alert = db.get(Alert, alert_id)
    item = record_feedback(db, alert, user, body.feedback_type, body.comments, incident.id)  # type: ignore[arg-type]
    db.commit()
    return {"id": item.id, "alert_id": item.alert_id, "feedback_type": item.feedback_type.value,
            "verified": item.verified, "alert_status": alert.status.value}  # type: ignore[union-attr]


@router.post("/feedback/{feedback_id}/void")
def void(feedback_id: int, body: VoidIn, user: User = Depends(admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    item = db.get(AnalystFeedback, feedback_id)
    if item is None:
        raise AppError(404, "feedback_not_found", "feedback not found")
    void_feedback(db, item, user, body.reason)
    db.commit()
    return {"id": item.id, "voided": item.voided}


@router.patch("/{incident_id}/legal-hold")
def legal_hold(incident_id: int, body: LegalHold, user: User = Depends(admin),
               db: Session = Depends(get_db)) -> dict[str, Any]:
    incident = _get(db, incident_id)
    incident.legal_hold = body.legal_hold
    append_audit(db, action="incident.legal_hold", user_id=user.id, entity_type="incident", entity_id=incident.id,
                 details={"legal_hold": body.legal_hold})
    db.commit()
    return _summary(incident)
