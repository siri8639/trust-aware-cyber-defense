"""Trust API (design: API table, "Trust /trust": evaluate, list, explanation, source history).

  POST /trust/evaluate/{alert_id}   run the Trust Evaluation agent                    Analyst
  GET  /trust/evaluations           list evaluations (filter by alert)                Viewer
  GET  /trust/evaluations/{id}      one evaluation: factors, basis, flags, explanation Viewer (masked)
  GET  /trust/weights               active weight set, source priors and thresholds   Viewer
  GET  /trust/sources               verified outcomes and precision per detector rule Viewer

Trust score, coverage and confidence are always separate fields; confidence is
"not_quantified" until an independent method exists (design).
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.trust_agent import TrustEvaluationAgent, TrustRequest
from app.api.deps import ROLE_RANK, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.models import Alert, AnalystFeedback, TrustEvaluation, TrustWeightSet, User
from app.models.enums import FeedbackType, UserRole
from app.schemas.messages import AgentMessage
from app.schemas.monitoring import mask_values
from app.services.audit import append_audit
from app.trust.config import TrustConfigError, load_trust_config
from app.trust.engine import FACTORS

router = APIRouter(prefix="/trust", tags=["trust"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)


class EvaluationOut(BaseModel):
    id: int
    alert_id: int
    created_at: datetime
    trust_score: float | None
    coverage: float
    confidence_status: str
    band: str | None
    flags: list[str]
    weight_set_version: str
    factors: dict[str, float | None]
    factor_basis: dict[str, Any] | None = None
    explanation: str | None = None
    input_hash: str


def _out(row: TrustEvaluation, version: str, *, detail: bool, mask: bool) -> EvaluationOut:
    basis = row.factor_basis or {}
    return EvaluationOut(
        id=row.id, alert_id=row.alert_id, created_at=row.created_at,
        trust_score=float(row.trust_score) if row.trust_score is not None else None, coverage=float(row.coverage),
        confidence_status=row.confidence_status.value, band=basis.get("_band"), flags=list(row.flags),
        weight_set_version=version,
        factors={f: float(getattr(row, f)) if getattr(row, f) is not None else None for f in FACTORS},
        factor_basis=(mask_values(basis) if mask else basis) if detail else None,
        explanation=row.explanation if detail else None, input_hash=row.input_hash)


@router.post("/evaluate/{alert_id}", response_model=AgentMessage)
def evaluate_alert(alert_id: int, request: Request, user: User = Depends(analyst), db: Session = Depends(get_db),
                   settings: Settings = Depends(get_settings_dep)) -> AgentMessage:
    if db.get(Alert, alert_id) is None:
        raise AppError(404, "alert_not_found", "alert not found")
    message = TrustEvaluationAgent(settings, getattr(request.app.state, "graph_store", None)).execute(TrustRequest(alert_id=alert_id), db,
                                                     input_reference=f"alert:{alert_id}")
    result = message.payload.get("result") or {}
    append_audit(db, action="trust.evaluate", user_id=user.id, entity_type="alert", entity_id=alert_id,
                 details={"status": message.status, "trust_score": result.get("trust_score"),
                          "coverage": result.get("coverage"), "flags": result.get("flags"), "error": message.error})
    db.commit()
    return message


@router.get("/evaluations", response_model=list[EvaluationOut])
def list_evaluations(alert_id: int | None = Query(default=None, ge=1), limit: int = Query(default=50, ge=1, le=200),
                     offset: int = Query(default=0, ge=0), _: User = Depends(viewer),
                     db: Session = Depends(get_db)) -> list[EvaluationOut]:
    query = select(TrustEvaluation, TrustWeightSet.version).join(TrustWeightSet)
    if alert_id is not None:
        query = query.where(TrustEvaluation.alert_id == alert_id)
    rows = db.execute(query.order_by(TrustEvaluation.id.desc()).limit(limit).offset(offset)).all()
    return [_out(row, version, detail=False, mask=False) for row, version in rows]


@router.get("/evaluations/{evaluation_id}", response_model=EvaluationOut)
def get_evaluation(evaluation_id: int, user: User = Depends(viewer), db: Session = Depends(get_db)) -> EvaluationOut:
    found = db.execute(select(TrustEvaluation, TrustWeightSet.version).join(TrustWeightSet)
                       .where(TrustEvaluation.id == evaluation_id)).first()
    if found is None:
        raise AppError(404, "evaluation_not_found", "trust evaluation not found")
    return _out(found[0], found[1], detail=True, mask=ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST])


@router.get("/weights")
def weights(_: User = Depends(viewer), db: Session = Depends(get_db),
            settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    try:
        config = load_trust_config(Path(settings.trust_config_file) if settings.trust_config_file else None)
    except TrustConfigError as error:
        raise AppError(500, "trust_config_invalid", str(error)) from None
    active = db.scalars(select(TrustWeightSet).where(TrustWeightSet.is_active.is_(True))).first()
    return {"version": config.version, "weights": config.weight_set().weights,
            "active_in_database": active.version if active else None,
            "source_reliability": config.source_reliability, "thresholds": config.thresholds.model_dump(),
            "bands": config.bands.model_dump(), "freshness": config.freshness.model_dump(),
            "evidence_quality": config.evidence_quality.model_dump(), "provisional": True}


@router.get("/sources")
def source_history(_: User = Depends(viewer), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """Verified, non-voided outcomes per detector, rule and rule version (what historical precision uses)."""
    rows = db.execute(
        select(Alert.detector_id, Alert.rule_id, Alert.rule_version, AnalystFeedback.feedback_type, func.count())
        .join(Alert, Alert.id == AnalystFeedback.alert_id)
        .where(AnalystFeedback.verified.is_(True), AnalystFeedback.voided.is_(False),
               AnalystFeedback.feedback_type.in_([FeedbackType.TRUE_POSITIVE, FeedbackType.FALSE_POSITIVE]))
        .group_by(Alert.detector_id, Alert.rule_id, Alert.rule_version, AnalystFeedback.feedback_type)).all()
    table: dict[tuple, dict[str, Any]] = {}
    for detector, rule, version, kind, count in rows:
        entry = table.setdefault((detector, rule, version), {"detector_id": detector, "rule_id": rule,
                                                             "rule_version": version, "true_positives": 0,
                                                             "false_positives": 0})
        entry["true_positives" if kind is FeedbackType.TRUE_POSITIVE else "false_positives"] += count
    for entry in table.values():
        n = entry["true_positives"] + entry["false_positives"]
        entry["verified_outcomes"] = n
        entry["precision_estimate"] = round((1 + entry["true_positives"]) / (2 + n), 4) if n >= 10 else None
    return sorted(table.values(), key=lambda e: (e["detector_id"], str(e["rule_id"]), str(e["rule_version"])))
