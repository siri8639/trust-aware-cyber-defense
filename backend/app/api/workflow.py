"""Workflow API: run the multi-agent workflow, inspect executions, replay decisions, agent status.

  POST /workflow/run                        collect -> detect -> per alert: analyse ... report   Analyst
  GET  /workflow/executions                 recent executions with each agent's status            Viewer
  GET  /workflow/executions/{execution_id}  every agent record of one execution                   Viewer
  GET  /workflow/replay/{execution_id}      recompute trust scores and decisions; report mismatches Admin
  GET  /system/agents                       per-agent status: last run, runs, failures, timing    Viewer
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.models import AgentExecution, User
from app.models.enums import AgentStatus, DataMode, UserRole
from app.services.audit import append_audit
from app.workflow.graph import Workflow
from app.workflow.replay import replay

router = APIRouter(prefix="/workflow", tags=["workflow"])
agents_router = APIRouter(prefix="/system", tags=["system"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)
admin = require_role(UserRole.ADMIN)
AGENTS = ("log_collection", "threat_detection", "threat_analysis", "trust_evaluation", "decision", "response",
          "report_generation")


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_mode: DataMode
    job_ids: list[int] = Field(default_factory=list, max_length=100)
    since: datetime | None = None
    until: datetime | None = None

    @model_validator(mode="after")
    def _scope(self) -> RunRequest:
        if not self.job_ids and not (self.since and self.until):
            raise ValueError("give ingestion job ids, or both 'since' and 'until'")
        return self


def make_workflow(request: Request, settings: Settings) -> Workflow:
    state = request.app.state
    if hasattr(state, "workflow_factory"):
        return state.workflow_factory()
    return Workflow(settings, state.session_factory, graph=getattr(state, "graph_store", None),
                    knowledge=getattr(state, "knowledge_store", None),
                    intel_transport=getattr(state, "intel_transport", None),
                    publish=getattr(state, "publish_event", None))


def _uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise AppError(422, "invalid_execution_id", "not a valid execution id") from None


@router.post("/run")
def run_workflow(body: RunRequest, request: Request, user: User = Depends(analyst), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    summary = make_workflow(request, settings).run(body.data_mode, body.job_ids, body.since, body.until)
    append_audit(db, action="workflow.run", user_id=user.id, entity_type="execution",
                 entity_id=summary["execution_id"],
                 details={"data_mode": body.data_mode.value, "job_ids": body.job_ids, "alerts": len(summary["alerts"]),
                          "errors": summary["errors"][:10]})
    db.commit()
    return summary


@router.get("/executions")
def executions(limit: int = 30, _: User = Depends(viewer), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 100))
    recent = db.execute(select(AgentExecution.execution_id, func.min(AgentExecution.started_at).label("started"),
                               func.max(AgentExecution.finished_at).label("finished"), func.count().label("records"))
                        .group_by(AgentExecution.execution_id).order_by(func.min(AgentExecution.started_at).desc())
                        .limit(limit)).all()
    result = []
    for row in recent:
        statuses = db.execute(select(AgentExecution.agent_name, AgentExecution.status, func.count())
                              .where(AgentExecution.execution_id == row.execution_id)
                              .group_by(AgentExecution.agent_name, AgentExecution.status)).all()
        per_agent: dict[str, dict[str, int]] = {}
        for agent, status, count in statuses:
            per_agent.setdefault(agent, {})[status.value] = count
        result.append({"execution_id": str(row.execution_id), "started_at": row.started, "finished_at": row.finished,
                       "records": row.records, "agents": per_agent,
                       "failed": any("failed" in v for v in per_agent.values())})
    return result


@router.get("/executions/{execution_id}")
def execution_detail(execution_id: str, _: User = Depends(viewer), db: Session = Depends(get_db)) -> dict[str, Any]:
    records = db.scalars(select(AgentExecution).where(AgentExecution.execution_id == _uuid(execution_id))
                         .order_by(AgentExecution.id)).all()
    if not records:
        raise AppError(404, "execution_not_found", "no agent records for this execution")
    return {"execution_id": execution_id, "agents": [
        {"id": r.id, "agent": r.agent_name, "version": r.agent_version, "input_reference": r.input_reference,
         "status": r.status.value, "started_at": r.started_at, "finished_at": r.finished_at,
         "duration_ms": r.execution_time_ms, "error": r.error_message, "input_hash": r.input_hash,
         "output_hash": r.output_hash} for r in records]}


@router.get("/replay/{execution_id}")
def replay_execution(execution_id: str, user: User = Depends(admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    result = replay(db, _uuid(execution_id))
    append_audit(db, action="workflow.replay", user_id=user.id, entity_type="execution", entity_id=execution_id,
                 details={"replayed": result["replayed"], "mismatches": result["mismatches"]})
    db.commit()
    return result


@agents_router.get("/agents")
def agent_status(_: User = Depends(viewer), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    """The seven agents. Log Collection runs inside ingestion jobs; its records are named log_collection."""
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    result = []
    for agent in AGENTS:
        last = db.scalars(select(AgentExecution).where(AgentExecution.agent_name == agent)
                          .order_by(AgentExecution.id.desc()).limit(1)).first()
        counts = dict(db.execute(select(AgentExecution.status, func.count()).where(
            AgentExecution.agent_name == agent, AgentExecution.created_at >= since)
            .group_by(AgentExecution.status)).all())
        average = db.scalar(select(func.avg(AgentExecution.execution_time_ms)).where(
            AgentExecution.agent_name == agent, AgentExecution.created_at >= since))
        result.append({"agent": agent, "last_status": last.status.value if last else None,
                       "last_run_at": last.created_at if last else None,
                       "last_error": last.error_message if last else None,
                       "runs_24h": sum(counts.values()), "failures_24h": counts.get(AgentStatus.FAILED, 0),
                       "average_ms_24h": round(float(average), 1) if average is not None else None})
    return result
