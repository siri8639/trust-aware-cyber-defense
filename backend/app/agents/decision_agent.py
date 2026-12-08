"""Agent 5: Decision (design: "Decision policy and response safety").

Input: one alert. Reads the stored upstream results and applies the versioned policy with
the pure decide() function. The pipeline counts as incomplete (rule R0) when any upstream
result is missing, failed or out of date:
  - the detection run that raised the alert had a failed detector;
  - the threat assessment is missing or failed;
  - the trust evaluation is missing, or older than the latest threat assessment.
"Deprioritize - pending review" changes only the alert's queue status; nothing is deleted.
"""

from __future__ import annotations

import ipaddress
import uuid
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import Settings
from app.decision.policy import DecisionInput, DecisionResult, PolicyError, decide, load_policy, sync_policy
from app.models import AgentExecution, Alert, Decision, TrustEvaluation
from app.models.enums import AlertStatus, DecisionAction
from app.schemas.monitoring import is_internal


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: int = Field(ge=1)
    upstream_problems: list[str] = Field(default_factory=list)  # set by the workflow when an agent failed


class DecisionOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision_id: int
    alert_id: int
    trust_evaluation_id: int | None
    inputs: DecisionInput
    result: DecisionResult


def _internal(value: str | None) -> bool:
    try:
        return value is not None and is_internal(ipaddress.ip_address(value))
    except ValueError:
        return False


def pipeline_problems(session: Session, alert: Alert) -> tuple[list[str], TrustEvaluation | None]:
    problems: list[str] = []
    if alert.execution_id is not None:
        detection = session.scalars(select(AgentExecution).where(
            AgentExecution.execution_id == alert.execution_id,
            AgentExecution.agent_name == "threat_detection")).first()
        detectors = ((detection.output or {}).get("payload") or {}).get("detectors", []) if detection else []
        failed = [d["detector"] for d in detectors if d.get("status") == "failed"]
        if failed:
            problems.append(f"detector(s) failed in the detection run: {', '.join(failed)}")
    analysis = session.scalars(select(AgentExecution).where(
        AgentExecution.agent_name == "threat_analysis", AgentExecution.input_reference == f"alert:{alert.id}")
        .order_by(AgentExecution.id.desc()).limit(1)).first()
    if analysis is None:
        problems.append("threat analysis has not run for this alert")
    elif analysis.status.value != "succeeded":
        problems.append(f"threat analysis failed: {analysis.error_message}")
    trust = session.scalars(select(TrustEvaluation).where(TrustEvaluation.alert_id == alert.id)
                            .order_by(TrustEvaluation.id.desc()).limit(1)).first()
    if trust is None:
        problems.append("trust evaluation has not run for this alert")
    elif analysis is not None and trust.created_at < analysis.created_at:
        problems.append("the trust evaluation is older than the latest threat assessment")
    return problems, trust


class DecisionAgent(BaseAgent[DecisionRequest, DecisionOutput]):
    name: ClassVar[str] = "decision"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = DecisionRequest
    output_model: ClassVar[type[BaseModel]] = DecisionOutput

    def __init__(self, settings: Settings, policy_path: Path | None = None) -> None:
        super().__init__()
        self.settings = settings
        self.policy_path = policy_path

    def evidence_refs(self, data: DecisionRequest, output: DecisionOutput | None) -> list[str]:
        return [f"alert:{data.alert_id}"] + ([f"decision:{output.decision_id}"] if output else [])

    def run(self, data: DecisionRequest, session: Session, execution_id: uuid.UUID) -> DecisionOutput:
        alert = session.get(Alert, data.alert_id)
        if alert is None:
            raise AgentError(f"alert {data.alert_id} does not exist")
        try:
            policy = load_policy(self.policy_path)
            policy_row = sync_policy(session, policy)
        except PolicyError as error:
            raise AgentError(str(error)) from None
        problems, trust = pipeline_problems(session, alert)
        problems = [*data.upstream_problems, *problems]
        entity = (alert.evidence or {}).get("entity") or {}
        src, dst = entity.get("source_ip"), entity.get("destination_ip")
        inputs = DecisionInput(
            pipeline_complete=not problems, upstream_problems=tuple(problems), severity=alert.severity,
            trust_score=float(trust.trust_score) if trust is not None and trust.trust_score is not None else None,
            coverage=float(trust.coverage) if trust is not None else None,
            flags=tuple(trust.flags) if trust is not None else (), category=alert.attack_type,
            internal_host_involved=_internal(src) or _internal(dst),
            source_external=src is not None and not _internal(src))
        result = decide(policy, inputs)
        decision = Decision(alert_id=alert.id, execution_id=execution_id, action=result.action, rule_id=result.rule_id,
                            policy_version_id=policy_row.id, reasons=result.reasons, input_hash=result.input_hash)
        session.add(decision)
        if result.action is DecisionAction.DEPRIORITIZE_PENDING_REVIEW:
            alert.status = AlertStatus.DEPRIORITIZED_PENDING_REVIEW
        session.flush()
        return DecisionOutput(decision_id=decision.id, alert_id=alert.id,
                              trust_evaluation_id=trust.id if trust else None, inputs=inputs, result=result)
