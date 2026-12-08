"""Incidents and analyst feedback (design: "Historical detector precision", roles, "Deprioritize").

- An incident groups the response to one alert; an alert reuses its existing incident.
- Feedback from analysts and admins is verified; viewers cannot give feedback.
- A corrected verdict voids the earlier verified verdict (kept in the table and the audit
  log) and records the new one, so the counts move from one side to the other.
- Admins can void feedback. Only verified feedback can mark an alert a false positive.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import Alert, AnalystFeedback, Incident, IncidentAlert, User
from app.models.enums import AlertStatus, DecisionAction, FeedbackType, IncidentStatus, UserRole
from app.services.audit import append_audit

VERDICTS = (FeedbackType.TRUE_POSITIVE, FeedbackType.FALSE_POSITIVE)


def incident_for(session: Session, alert: Alert, decision: DecisionAction | None,
                 trust_score: float | None) -> Incident:
    existing = session.scalars(select(Incident).where(Incident.alert_id == alert.id)).first()
    if existing is None:
        linked = session.scalars(select(Incident).join(IncidentAlert, IncidentAlert.incident_id == Incident.id)
                                 .where(IncidentAlert.alert_id == alert.id)).first()
        existing = linked
    if existing is not None:
        existing.decision = decision
        existing.trust_score = trust_score
        existing.severity = alert.severity
        return existing
    entity = (alert.evidence or {}).get("entity") or {}
    name = f"{alert.attack_type.value.replace('_', ' ')}: {entity.get('source_ip') or 'multiple sources'} -> " \
           f"{entity.get('destination_ip') or 'unknown'}"
    incident = Incident(alert_id=alert.id, incident_name=name[:200], attack_type=alert.attack_type,
                        severity=alert.severity, trust_score=trust_score, decision=decision,
                        incident_status=IncidentStatus.OPEN)
    session.add(incident)
    session.flush()
    return incident


def record_feedback(session: Session, alert: Alert, user: User, feedback_type: FeedbackType,
                    comments: str | None, incident_id: int | None = None) -> AnalystFeedback:
    if user.role not in (UserRole.ANALYST, UserRole.ADMIN):
        raise AppError(403, "forbidden", "only analysts and admins can give feedback")
    verified = True
    if feedback_type in VERDICTS:
        previous = session.scalars(select(AnalystFeedback).where(
            AnalystFeedback.alert_id == alert.id, AnalystFeedback.verified.is_(True),
            AnalystFeedback.voided.is_(False), AnalystFeedback.feedback_type.in_(VERDICTS))).all()
        if any(p.feedback_type == feedback_type for p in previous):
            raise AppError(409, "verdict_exists", "this verdict is already recorded for the alert")
        now = datetime.now(timezone.utc)
        for old in previous:  # a correction: the earlier verdict stops counting
            old.voided, old.voided_by, old.voided_at = True, user.id, now
            append_audit(session, action="feedback.corrected", user_id=user.id, entity_type="feedback",
                         entity_id=old.id, details={"from": old.feedback_type.value, "to": feedback_type.value})
        alert.status = (AlertStatus.CONFIRMED_TRUE_POSITIVE if feedback_type is FeedbackType.TRUE_POSITIVE
                        else AlertStatus.CONFIRMED_FALSE_POSITIVE)
    item = AnalystFeedback(alert_id=alert.id, incident_id=incident_id, user_id=user.id, feedback_type=feedback_type,
                           comments=(comments or None), verified=verified, detector_id=alert.detector_id,
                           rule_version=alert.rule_version)
    session.add(item)
    session.flush()
    append_audit(session, action="feedback.recorded", user_id=user.id, entity_type="feedback", entity_id=item.id,
                 details={"alert_id": alert.id, "type": feedback_type.value, "verified": verified})
    return item


def void_feedback(session: Session, item: AnalystFeedback, admin: User, reason: str) -> None:
    if admin.role is not UserRole.ADMIN:
        raise AppError(403, "forbidden", "only admins can void feedback")
    if item.voided:
        raise AppError(409, "already_voided", "this feedback is already voided")
    item.voided, item.voided_by, item.voided_at = True, admin.id, datetime.now(timezone.utc)
    append_audit(session, action="feedback.voided", user_id=admin.id, entity_type="feedback", entity_id=item.id,
                 details={"reason": reason[:300]})
