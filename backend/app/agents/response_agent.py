"""Agent 6: Response (design: "Response modes").

Input: one decision. Creates (or reuses) the alert's incident and records its response
actions in the configured mode. Nothing on the network runs here: blocking and isolation
in authorized mode wait for an admin's approval, which runs the five-condition gate in
app/response/actions.py. A deprioritized alert gets no incident and no actions.
"""

from __future__ import annotations

import ipaddress
import uuid
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import ResponseMode, Settings
from app.models import Alert, Decision, ResponseAction, TrustEvaluation
from app.models.enums import (AuthorizationStatus, DecisionAction, ExecutionStatus, IncidentStatus,
                              ResponseActionType)
from app.response.actions import NETWORK_ACTIONS, commands, plan, scope_problems
from app.schemas.monitoring import is_internal
from app.services.incidents import incident_for


class ResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision_id: int = Field(ge=1)


class ResponseOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision_id: int
    incident_id: int | None
    mode: str
    actions: list[dict[str, Any]]


def _internal(value: str) -> bool:
    try:
        return is_internal(ipaddress.ip_address(value))
    except ValueError:
        return False


class ResponseAgent(BaseAgent[ResponseRequest, ResponseOutput]):
    name: ClassVar[str] = "response"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = ResponseRequest
    output_model: ClassVar[type[BaseModel]] = ResponseOutput

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings

    def evidence_refs(self, data: ResponseRequest, output: ResponseOutput | None) -> list[str]:
        refs = [f"decision:{data.decision_id}"]
        return refs + ([f"incident:{output.incident_id}"] if output and output.incident_id else [])

    def run(self, data: ResponseRequest, session: Session, execution_id: uuid.UUID) -> ResponseOutput:
        decision = session.get(Decision, data.decision_id)
        if decision is None:
            raise AgentError(f"decision {data.decision_id} does not exist")
        mode = self.settings.response_mode
        if decision.action is DecisionAction.DEPRIORITIZE_PENDING_REVIEW:
            return ResponseOutput(decision_id=decision.id, incident_id=None, mode=mode.value, actions=[])
        alert = session.get(Alert, decision.alert_id)
        assert alert is not None  # nosec B101 - foreign key guarantees the alert
        trust = session.scalars(select(TrustEvaluation).where(TrustEvaluation.alert_id == alert.id)
                                .order_by(TrustEvaluation.id.desc()).limit(1)).first()
        score = float(trust.trust_score) if trust is not None and trust.trust_score is not None else None
        incident = incident_for(session, alert, decision.action, score)
        entity = (alert.evidence or {}).get("entity") or {}
        recorded = []
        for planned in plan(decision.action, entity, incident.id, _internal):
            action = ResponseAction(incident_id=incident.id, decision_id=decision.id, action_type=planned.action_type,
                                    target=planned.target, reason=planned.reason, mode=mode, trust_score=score,
                                    authorization_status=AuthorizationStatus.NOT_REQUIRED,
                                    execution_status=ExecutionStatus.SIMULATED)
            if planned.action_type in NETWORK_ACTIONS:
                self._network_action(action)
            else:  # internal record-keeping: carried out in every mode
                action.execution_status = ExecutionStatus.EXECUTED
                action.result = {"done": planned.reason, "network": False}
                if planned.action_type is ResponseActionType.UPDATE_STATUS \
                        and incident.incident_status is IncidentStatus.OPEN:
                    incident.incident_status = IncidentStatus.INVESTIGATING
            session.add(action)
            session.flush()
            recorded.append({"id": action.id, "type": action.action_type.value, "target": action.target,
                             "authorization": action.authorization_status.value,
                             "execution": action.execution_status.value, "result": action.result})
        return ResponseOutput(decision_id=decision.id, incident_id=incident.id, mode=mode.value, actions=recorded)

    def _network_action(self, action: ResponseAction) -> None:
        mode = self.settings.response_mode
        if mode is ResponseMode.SIMULATION:
            action.execution_status = ExecutionStatus.SIMULATED
            action.result = {"would": f"{action.action_type.value} {action.target}",
                             "note": "simulation mode: no command was built or run"}
            return
        built = commands(action.action_type, action.target, self.settings)
        problems = scope_problems(action.target, self.settings)
        if mode is ResponseMode.DRY_RUN:
            action.execution_status = ExecutionStatus.DRY_RUN_READY
            action.result = {"commands": built, "scope_problems": problems, "note": "dry run: nothing was run"}
            return
        action.authorization_status = AuthorizationStatus.PENDING  # authorized mode: an admin must approve
        action.execution_status = ExecutionStatus.PENDING
        action.result = {"commands": built, "scope_problems": problems}
