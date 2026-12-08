"""Dashboard API (design: API table, "Dashboard /dashboard": summary, recent alerts, attack and trust
distribution, agent activity, trends).

Every count is broken down by data mode (live, uploaded, historical, demo), so demo traffic is
never presented as real traffic. Trust distribution uses each alert's latest evaluation and keeps
trust score and coverage separate; confidence is reported as not yet quantified.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.database import get_db
from app.models import Alert, Incident, IngestionJob, NetworkEvent, Report, ResponseAction, TrustEvaluation, User
from app.models.enums import AuthorizationStatus, IncidentStatus, UserRole
from app.trust.engine import band_for, Thresholds

router = APIRouter(prefix="/dashboard", tags=["dashboard"])
viewer = require_role(UserRole.VIEWER)
ALERT_MODE = Alert.evidence["data_mode"].astext


def _by(db: Session, column: Any, *where: Any) -> dict[str, int]:
    rows = db.execute(select(column, func.count()).where(*where).group_by(column)).all()
    return {str(getattr(k, "value", k)): n for k, n in rows}


@router.get("/summary")
def summary(_: User = Depends(viewer), db: Session = Depends(get_db)) -> dict[str, Any]:
    open_states = [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]
    return {
        "events_by_data_mode": _by(db, NetworkEvent.data_mode),
        "jobs_by_status": _by(db, IngestionJob.status),
        "alerts_by_data_mode": _by(db, ALERT_MODE),
        "alerts_by_status": _by(db, Alert.status),
        "alerts_by_severity": _by(db, Alert.severity),
        "open_incidents": db.scalar(select(func.count()).select_from(Incident)
                                    .where(Incident.incident_status.in_(open_states))) or 0,
        "pending_approvals": db.scalar(select(func.count()).select_from(ResponseAction).where(
            ResponseAction.authorization_status == AuthorizationStatus.PENDING)) or 0,
        "reports": db.scalar(select(func.count()).select_from(Report)) or 0,
        "confidence": "not yet quantified",
    }


@router.get("/distributions")
def distributions(data_mode: str | None = Query(default=None, max_length=20), _: User = Depends(viewer),
                  db: Session = Depends(get_db)) -> dict[str, Any]:
    where = [ALERT_MODE == data_mode] if data_mode else []
    latest = select(TrustEvaluation.alert_id, func.max(TrustEvaluation.id).label("id")).group_by(
        TrustEvaluation.alert_id).subquery()
    rows = db.execute(select(TrustEvaluation.trust_score, TrustEvaluation.coverage)
                      .join(latest, latest.c.id == TrustEvaluation.id)
                      .join(Alert, Alert.id == TrustEvaluation.alert_id).where(*where)).all()
    thresholds = Thresholds()
    bands: dict[str, int] = {"high": 0, "medium": 0, "low": 0, "very_low": 0}
    coverage = {"below_0.6": 0, "0.6_or_more": 0}
    for score, cov in rows:
        if score is not None:
            bands[band_for(float(score), thresholds)] += 1
        coverage["below_0.6" if float(cov) < thresholds.insufficient_coverage else "0.6_or_more"] += 1
    return {"data_mode": data_mode or "all", "attack_categories": _by(db, Alert.attack_type, *where),
            "severities": _by(db, Alert.severity, *where), "detection_methods": _by(db, Alert.detection_method, *where),
            "trust_bands": bands, "coverage": coverage, "evaluated_alerts": len(rows),
            "confidence": "not yet quantified"}


@router.get("/trends")
def trends(days: int = Query(default=14, ge=1, le=90), _: User = Depends(viewer),
           db: Session = Depends(get_db)) -> dict[str, Any]:
    """Alerts per day (by when they were raised) and events per day (by original event time)."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    alert_day = func.date_trunc("day", Alert.created_at)
    event_day = func.date_trunc("day", NetworkEvent.timestamp)
    alerts = db.execute(select(alert_day, Alert.attack_type, func.count()).where(Alert.created_at >= since)
                        .group_by(alert_day, Alert.attack_type).order_by(alert_day)).all()
    events = db.execute(select(event_day, NetworkEvent.data_mode, func.count()).where(NetworkEvent.timestamp >= since)
                        .group_by(event_day, NetworkEvent.data_mode).order_by(event_day)).all()
    return {"days": days,
            "alerts": [{"day": d.date().isoformat(), "category": c.value, "count": n} for d, c, n in alerts],
            "events": [{"day": d.date().isoformat(), "data_mode": m.value, "count": n} for d, m, n in events],
            "note": "events without an original timestamp are not placed on the timeline"}
