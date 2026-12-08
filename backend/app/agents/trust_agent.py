"""Agent 4: Trust Evaluation (design: "Agents", row 4; "Trust scoring methodology").

Input: one alert. Output: TrustEvaluation (trust score, coverage, confidence status,
per-factor values and basis, weight-set version, flags, explanation), stored in
trust_evaluations. The score comes only from the deterministic engine in
app/trust/engine.py; no language model is involved.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import Settings
from app.models import Alert, TrustEvaluation, TrustWeightSet
from app.models.enums import ConfidenceStatus
from app.trust.config import TrustConfigError, load_trust_config, sync_weight_set
from app.trust.engine import TrustResult, evaluate
from app.trust.inputs import gather, latest_assessment
from app.graph.projection import GraphStore, GraphUnavailable


class TrustRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: int = Field(ge=1)
    as_of: datetime | None = None  # default: now; given explicitly to reproduce an evaluation


class TrustOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evaluation_id: int
    alert_id: int
    as_of: datetime
    result: TrustResult


class TrustEvaluationAgent(BaseAgent[TrustRequest, TrustOutput]):
    name: ClassVar[str] = "trust_evaluation"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = TrustRequest
    output_model: ClassVar[type[BaseModel]] = TrustOutput

    def __init__(self, settings: Settings, graph: GraphStore | None = None) -> None:
        super().__init__()
        self.settings = settings
        self.graph = graph

    def evidence_refs(self, data: TrustRequest, output: TrustOutput | None) -> list[str]:
        refs = [f"alert:{data.alert_id}"]
        return refs + ([f"trust_evaluation:{output.evaluation_id}"] if output else [])

    def run(self, data: TrustRequest, session: Session, execution_id: uuid.UUID) -> TrustOutput:
        alert = session.get(Alert, data.alert_id)
        if alert is None:
            raise AgentError(f"alert {data.alert_id} does not exist")
        try:
            config = load_trust_config(Path(self.settings.trust_config_file) if self.settings.trust_config_file else None)
            weight_row = session.scalars(select(TrustWeightSet).where(TrustWeightSet.version == config.version)).first() \
                or sync_weight_set(session, config)
        except TrustConfigError as error:
            raise AgentError(str(error)) from None
        as_of = data.as_of or datetime.now(timezone.utc)
        if as_of.tzinfo is None:
            raise AgentError("as_of must include a time zone")
        inputs, context = gather(session, alert, config, as_of)
        result = evaluate(inputs, config.weight_set(), config.limits())
        context["graph_history"] = self._past_incidents(session, alert)
        record = TrustEvaluation(
            alert_id=alert.id, execution_id=execution_id, trust_score=result.trust_score, coverage=result.coverage,
            confidence_status=ConfidenceStatus.NOT_QUANTIFIED, flags=result.flags, weight_set_id=weight_row.id,
            factor_basis={**result.factor_basis, "_context": context, "_band": result.band,
                          "_trust_config_sha256": config.file_sha256,
                          # Stored for replay: the exact engine inputs besides the factor values.
                          "_input_flags": list(inputs.input_flags), "_thresholds": config.limits().model_dump()},
            explanation=result.explanation, input_hash=result.input_hash,
            **{name: value for name, value in result.factors.items()})
        session.add(record)
        session.flush()
        return TrustOutput(evaluation_id=record.id, alert_id=alert.id, as_of=as_of, result=result)

    def _past_incidents(self, session: Session, alert: Alert) -> dict[str, object]:
        """Past incidents with the same address and technique (design). Context only: never part of the score."""
        if self.graph is None:
            return {"status": "not_configured"}
        source = ((alert.evidence or {}).get("entity") or {}).get("source_ip")
        if not source:
            return {"status": "no_source_address"}
        assessment = latest_assessment(session, alert.id, datetime.now(timezone.utc)) or {}
        techniques = [t["id"] for t in assessment.get("techniques", [])]
        try:
            history = self.graph.ip_history(source, techniques, exclude_alert=alert.id)
        except GraphUnavailable as error:
            return {"status": "unavailable", "reason": str(error)}
        return {"status": "ok", "past_incidents": history["past_incidents"]}

