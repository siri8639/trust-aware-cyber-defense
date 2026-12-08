"""Decision and Response API (design: API table, "Decision and response /response").

  POST /response/decide/{alert_id}         Decision agent, then Response agent            Analyst
  GET  /response/decisions                 decisions (filter by alert)                    Viewer
  GET  /response/actions                   response actions (filter by incident, status)  Viewer
  GET  /response/actions/{id}/preview      commands, scope check, what still blocks it   Analyst
  POST /response/actions/{id}/approve      admin approval; runs only if all five hold     Admin
  POST /response/actions/{id}/reject       admin rejection                                Admin
  GET  /response/policy                    the active policy rules                        Viewer
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.decision_agent import DecisionAgent, DecisionRequest
from app.agents.response_agent import ResponseAgent, ResponseRequest
from app.api.deps import get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.decision.policy import PolicyError, describe, load_policy
from app.models import Alert, Decision, DecisionPolicyVersion, ResponseAction, User
from app.models.enums import AuthorizationStatus, ExecutionStatus, UserRole
from app.response.actions import NETWORK_ACTIONS, authorization_problems, commands, execute, scope_problems
from app.services.audit import append_audit

router = APIRouter(prefix="/response", tags=["response"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)
admin = require_role(UserRole.ADMIN)


def _action_out(a: ResponseAction) -> dict[str, Any]:
    return {"id": a.id, "incident_id": a.incident_id, "decision_id": a.decision_id, "action_type": a.action_type.value,
            "target": a.target, "reason": a.reason, "mode": a.mode.value,
            "trust_score": float(a.trust_score) if a.trust_score is not None else None,
            "authorization_status": a.authorization_status.value, "approved_by": a.approved_by,
            "execution_status": a.execution_status.value, "result": a.result,
            "executed_at": a.executed_at, "created_at": a.created_at}


def _get_action(db: Session, action_id: int) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if action is None:
        raise AppError(404, "action_not_found", "response action not found")
    return action


@router.post("/decide/{alert_id}")
def decide_alert(alert_id: int, user: User = Depends(analyst), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    if db.get(Alert, alert_id) is None:
        raise AppError(404, "alert_not_found", "alert not found")
    decision = DecisionAgent(settings).execute(DecisionRequest(alert_id=alert_id), db,
                                               input_reference=f"alert:{alert_id}")
    response = None
    if decision.status == "succeeded":
        response = ResponseAgent(settings).execute(
            ResponseRequest(decision_id=decision.payload["decision_id"]), db,
            execution_id=decision.execution_id, input_reference=f"decision:{decision.payload['decision_id']}")
    append_audit(db, action="response.decide", user_id=user.id, entity_type="alert", entity_id=alert_id,
                 details={"decision": decision.payload.get("result"), "error": decision.error,
                          "response_error": response.error if response else None})
    db.commit()
    return {"decision": decision.model_dump(mode="json"),
            "response": response.model_dump(mode="json") if response else None}


@router.get("/decisions")
def list_decisions(alert_id: int | None = Query(default=None, ge=1), limit: int = Query(default=50, ge=1, le=200),
                   _: User = Depends(viewer), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    query = select(Decision, DecisionPolicyVersion.version).join(DecisionPolicyVersion)
    if alert_id is not None:
        query = query.where(Decision.alert_id == alert_id)
    rows = db.execute(query.order_by(Decision.id.desc()).limit(limit)).all()
    return [{"id": d.id, "alert_id": d.alert_id, "action": d.action.value, "rule_id": d.rule_id,
             "policy_version": version, "reasons": d.reasons, "execution_id": str(d.execution_id) if d.execution_id else None,
             "created_at": d.created_at} for d, version in rows]


@router.get("/actions")
def list_actions(incident_id: int | None = Query(default=None, ge=1),
                 authorization_status: AuthorizationStatus | None = None, limit: int = Query(default=50, ge=1, le=200),
                 _: User = Depends(viewer), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    query = select(ResponseAction)
    if incident_id is not None:
        query = query.where(ResponseAction.incident_id == incident_id)
    if authorization_status is not None:
        query = query.where(ResponseAction.authorization_status == authorization_status)
    return [_action_out(a) for a in db.scalars(query.order_by(ResponseAction.id.desc()).limit(limit))]


@router.get("/actions/{action_id}/preview")
def preview(action_id: int, _: User = Depends(analyst), db: Session = Depends(get_db),
            settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    action = _get_action(db, action_id)
    if action.action_type not in NETWORK_ACTIONS:
        return {"action": _action_out(action), "commands": [], "note": "internal record-keeping action"}
    return {"action": _action_out(action), "commands": commands(action.action_type, action.target, settings),
            "scope_problems": scope_problems(action.target, settings),
            "still_needed_before_execution": authorization_problems(action.target, settings, approved_by_admin=False)}


@router.post("/actions/{action_id}/approve")
def approve(action_id: int, request: Request, user: User = Depends(admin), db: Session = Depends(get_db),
            settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    action = _get_action(db, action_id)
    if action.action_type not in NETWORK_ACTIONS or action.authorization_status is not AuthorizationStatus.PENDING:
        raise AppError(409, "not_awaiting_approval", "this action is not waiting for approval")
    action.authorization_status = AuthorizationStatus.APPROVED
    action.approved_by = user.id
    problems = authorization_problems(action.target, settings, approved_by_admin=True)
    if problems:
        action.execution_status = ExecutionStatus.REFUSED
        action.result = {**(action.result or {}), "refused": problems}
    else:
        runner = getattr(request.app.state, "response_runner", None)
        outcome = execute(commands(action.action_type, action.target, settings), *(runner and [runner] or []))
        action.execution_status = ExecutionStatus.EXECUTED if outcome["ok"] else ExecutionStatus.FAILED
        action.result = {**(action.result or {}), "execution": outcome}
        action.executed_at = datetime.now(timezone.utc)
    append_audit(db, action="response.approved", user_id=user.id, entity_type="response_action", entity_id=action.id,
                 details={"target": action.target, "type": action.action_type.value,
                          "execution_status": action.execution_status.value, "refused": problems or None})
    db.commit()
    return _action_out(action)


@router.post("/actions/{action_id}/reject")
def reject(action_id: int, user: User = Depends(admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    action = _get_action(db, action_id)
    if action.authorization_status is not AuthorizationStatus.PENDING:
        raise AppError(409, "not_awaiting_approval", "this action is not waiting for approval")
    action.authorization_status = AuthorizationStatus.REJECTED
    action.execution_status = ExecutionStatus.REFUSED
    action.approved_by = user.id
    append_audit(db, action="response.rejected", user_id=user.id, entity_type="response_action", entity_id=action.id,
                 details={"target": action.target})
    db.commit()
    return _action_out(action)


@router.get("/policy")
def policy(_: User = Depends(viewer)) -> dict[str, Any]:
    try:
        loaded = load_policy()
    except PolicyError as error:
        raise AppError(500, "policy_invalid", str(error)) from None
    return {"policy_version": loaded.policy_version, "sha256": loaded.content_sha256, "rules": describe(loaded)}
