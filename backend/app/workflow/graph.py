"""The multi-agent workflow (design: "Agents", "Shared state and messages", "Reconstructing a decision").

One execution id runs through every agent of a workflow run:

    collect -> detect -> for each alert: analyse -> retrieve_knowledge -> trust -> decide -> respond
                                         -> project_graph -> report

- Agents never call each other: each LangGraph node runs one agent and writes its validated
  message (the envelope) into the shared state. A message that fails validation stops that
  branch and is recorded as an error.
- Safety rule: if any agent before Decision failed or sent invalid data, the Decision agent
  receives those problems and can only choose Investigate (rule R0). If the Decision agent
  itself fails, the decision defaults to Investigate; it is never Deprioritize, Block or Isolate.
- A failed Response agent is recorded as failed and not retried. A failed Report leaves the
  run's report marked missing. Graph and knowledge outages are recorded as degraded.
- Every node commits its work, so a crash part-way leaves all earlier results stored.
- The trust engine and decision policy are deterministic Python; no language model is used.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.agents.analysis_agent import AnalysisRequest, ThreatAnalysisAgent
from app.agents.decision_agent import DecisionAgent, DecisionRequest
from app.agents.detection_agent import DetectionRequest, ThreatDetectionAgent
from app.agents.report_agent import ReportAgent, ReportRequest
from app.agents.response_agent import ResponseAgent, ResponseRequest
from app.agents.trust_agent import TrustEvaluationAgent, TrustRequest
from app.config import Settings
from app.decision.policy import PolicyError, load_policy, sync_policy
from app.graph.projection import GraphStore, GraphUnavailable
from app.knowledge.sources import retrieve_for_alert
from app.knowledge.store import KnowledgeStore
from app.models import Alert, Decision, IngestionJob
from app.models.enums import DataMode, DecisionAction, JobStatus, RedactionLevel, ReportFormat
from app.schemas.messages import AgentMessage

Publisher = Callable[[dict[str, Any]], None]


class AlertState(TypedDict, total=False):
    execution_id: str
    alert_id: int
    assessment: dict[str, Any] | None
    knowledge: dict[str, Any] | None
    trust: dict[str, Any] | None
    decision: dict[str, Any] | None
    response: dict[str, Any] | None
    graph: dict[str, Any] | None
    report: dict[str, Any] | None
    statuses: dict[str, str]
    errors: list[str]


class RunState(TypedDict, total=False):
    execution_id: str
    data_mode: str
    job_ids: list[int]
    since: str | None
    until: str | None
    collection: dict[str, Any]
    detection: dict[str, Any] | None
    alerts: list[dict[str, Any]]
    statuses: dict[str, str]
    versions: dict[str, Any]
    errors: list[str]


def _envelope(message: AgentMessage) -> AgentMessage:
    """Validate the message again at the node boundary; raises ValidationError when it is malformed."""
    return AgentMessage.model_validate(message.model_dump(mode="json"))


class Workflow:
    def __init__(self, settings: Settings, session_factory: sessionmaker[Session], *,
                 graph: GraphStore | None = None, knowledge: KnowledgeStore | None = None,
                 intel_transport: httpx.BaseTransport | None = None, publish: Publisher | None = None,
                 report_format: ReportFormat = ReportFormat.JSON) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.graph_store = graph
        self.knowledge = knowledge
        self.intel_transport = intel_transport
        self.publish = publish or (lambda event: None)
        self.report_format = report_format
        self.alert_graph = self._build_alert_graph()
        self.run_graph = self._build_run_graph()

    # --- Helpers --------------------------------------------------------------------------

    def _emit(self, kind: str, execution_id: str, **data: Any) -> None:
        try:
            self.publish({"type": kind, "execution_id": execution_id,
                          "at": datetime.now(timezone.utc).isoformat(), **data})
        except Exception:  # noqa: BLE001 - a broken listener must never break the workflow
            return

    def _agent_node(self, state: AlertState, name: str, call: Callable[[Session, uuid.UUID], AgentMessage],
                    key: str) -> AlertState:
        execution_id = uuid.UUID(state["execution_id"])
        self._emit("agent_started", state["execution_id"], agent=name, alert_id=state.get("alert_id"))
        statuses, errors = dict(state.get("statuses", {})), list(state.get("errors", []))
        with self.session_factory() as session:
            try:
                message = _envelope(call(session, execution_id))
                session.commit()
            except ValidationError as error:
                session.rollback()
                statuses[name] = "invalid"
                errors.append(f"{name}: invalid message ({error.error_count()} error(s))")
                self._emit("agent_finished", state["execution_id"], agent=name, status="invalid")
                return {"statuses": statuses, "errors": errors, key: None}
            except Exception as error:  # noqa: BLE001 - recorded; the safety rules decide what follows
                session.rollback()
                statuses[name] = "failed"
                errors.append(f"{name}: {type(error).__name__}")
                self._emit("agent_finished", state["execution_id"], agent=name, status="failed")
                return {"statuses": statuses, "errors": errors, key: None}
        statuses[name] = message.status
        if message.status != "succeeded":
            errors.append(f"{name}: {message.error}")
        self._emit("agent_finished", state["execution_id"], agent=name, status=message.status,
                   alert_id=state.get("alert_id"))
        return {"statuses": statuses, "errors": errors,
                key: message.payload if message.status == "succeeded" else None}

    # --- Per-alert nodes --------------------------------------------------------------------

    def _analyse(self, state: AlertState) -> AlertState:
        agent = ThreatAnalysisAgent(self.settings, self.intel_transport, self.graph_store)
        return self._agent_node(state, "threat_analysis", lambda s, e: agent.execute(
            AnalysisRequest(alert_id=state["alert_id"]), s, e, input_reference=f"alert:{state['alert_id']}"),
            "assessment")

    def _retrieve(self, state: AlertState) -> AlertState:
        statuses = dict(state.get("statuses", {}))
        if self.knowledge is None:
            statuses["knowledge_retrieval"] = "not_configured"
            return {"statuses": statuses, "knowledge": {"status": "not_configured", "passages": []}}
        with self.session_factory() as session:
            alert = session.get(Alert, state["alert_id"])
            category = alert.attack_type.value if alert else "other"
        techniques = (state.get("assessment") or {}).get("techniques", [])
        knowledge = retrieve_for_alert(self.knowledge, category, techniques)
        statuses["knowledge_retrieval"] = knowledge["status"]
        return {"statuses": statuses, "knowledge": knowledge}

    def _trust(self, state: AlertState) -> AlertState:
        agent = TrustEvaluationAgent(self.settings, self.graph_store)
        return self._agent_node(state, "trust_evaluation", lambda s, e: agent.execute(
            TrustRequest(alert_id=state["alert_id"]), s, e, input_reference=f"alert:{state['alert_id']}"), "trust")

    def _decide(self, state: AlertState) -> AlertState:
        problems = [e for e in state.get("errors", [])]
        for name in ("threat_analysis", "trust_evaluation"):
            if state.get("statuses", {}).get(name) != "succeeded" and not any(p.startswith(name) for p in problems):
                problems.append(f"{name}: did not succeed")
        agent = DecisionAgent(self.settings)
        result = self._agent_node(state, "decision", lambda s, e: agent.execute(
            DecisionRequest(alert_id=state["alert_id"], upstream_problems=problems), s, e,
            input_reference=f"alert:{state['alert_id']}"), "decision")
        if result.get("decision") is None:
            result["decision"] = self._default_investigate(state, result.get("errors", []))
        return result

    def _default_investigate(self, state: AlertState, errors: list[str]) -> dict[str, Any] | None:
        """The Decision agent failed: record Investigate (never Deprioritize, Block or Isolate)."""
        with self.session_factory() as session:
            try:
                policy_row = sync_policy(session, load_policy())
            except PolicyError:
                return None
            decision = Decision(alert_id=state["alert_id"], execution_id=uuid.UUID(state["execution_id"]),
                                action=DecisionAction.INVESTIGATE, rule_id="R0", policy_version_id=policy_row.id,
                                reasons=["decision agent failed; defaulted to investigate", *errors[-3:]],
                                input_hash="0" * 64)
            session.add(decision)
            session.commit()
            return {"decision_id": decision.id, "alert_id": state["alert_id"], "defaulted": True,
                    "result": {"rule_id": "R0", "action": "investigate"}}

    def _respond(self, state: AlertState) -> AlertState:
        decision = state.get("decision")
        if not decision:
            statuses = dict(state.get("statuses", {}))
            statuses["response"] = "skipped"
            return {"statuses": statuses, "response": None}
        agent = ResponseAgent(self.settings)
        return self._agent_node(state, "response", lambda s, e: agent.execute(
            ResponseRequest(decision_id=decision["decision_id"]), s, e,
            input_reference=f"decision:{decision['decision_id']}"), "response")

    def _project(self, state: AlertState) -> AlertState:
        statuses = dict(state.get("statuses", {}))
        if self.graph_store is None:
            statuses["graph"] = "not_configured"
            return {"statuses": statuses, "graph": None}
        with self.session_factory() as session:
            try:
                written = self.graph_store.project_alert(session, state["alert_id"])
                statuses["graph"] = "ok"
                return {"statuses": statuses, "graph": written}
            except GraphUnavailable as error:
                statuses["graph"] = "degraded"
                return {"statuses": statuses, "graph": {"status": "unavailable", "reason": str(error)}}

    def _report(self, state: AlertState) -> AlertState:
        incident_id = (state.get("response") or {}).get("incident_id")
        if not incident_id:
            statuses = dict(state.get("statuses", {}))
            statuses["report_generation"] = "skipped"
            return {"statuses": statuses, "report": None}
        agent = ReportAgent(self.settings)
        return self._agent_node(state, "report_generation", lambda s, e: agent.execute(
            ReportRequest(incident_id=incident_id, format=self.report_format,
                          redaction_level=RedactionLevel.REDACTED), s, e,
            input_reference=f"incident:{incident_id}"), "report")

    def _build_alert_graph(self) -> Any:
        graph = StateGraph(AlertState)
        steps = [("analyse", self._analyse), ("retrieve_knowledge", self._retrieve), ("trust", self._trust),
                 ("decide", self._decide), ("respond", self._respond), ("project_graph", self._project),
                 ("report", self._report)]
        for name, fn in steps:
            graph.add_node(name, fn)
        graph.add_edge(START, steps[0][0])
        for (a, _), (b, _) in zip(steps, steps[1:]):
            graph.add_edge(a, b)
        graph.add_edge(steps[-1][0], END)
        return graph.compile()

    # --- Run nodes ------------------------------------------------------------------------

    def _collect(self, state: RunState) -> RunState:
        """Log Collection runs when files are uploaded; this node checks the batch is complete."""
        statuses, errors = dict(state.get("statuses", {})), list(state.get("errors", []))
        with self.session_factory() as session:
            jobs = session.scalars(select(IngestionJob).where(IngestionJob.id.in_(state.get("job_ids") or []))).all()
        summary = {"jobs": [{"id": j.id, "status": j.status.value, "accepted": j.accepted_count,
                             "rejected": j.rejected_count, "data_mode": j.data_mode.value} for j in jobs]}
        unfinished = [j.id for j in jobs if j.status is not JobStatus.COMPLETED]
        wrong_mode = [j.id for j in jobs if j.data_mode.value != state["data_mode"]]
        missing = sorted(set(state.get("job_ids") or []) - {j.id for j in jobs})
        if unfinished or wrong_mode or missing:
            errors.append(f"log_collection: jobs not usable (unfinished {unfinished}, other data mode {wrong_mode}, "
                          f"missing {missing})")
            statuses["log_collection"] = "failed"
        else:
            statuses["log_collection"] = "succeeded"
        return {"collection": summary, "statuses": statuses, "errors": errors}

    def _detect(self, state: RunState) -> RunState:
        statuses, errors = dict(state.get("statuses", {})), list(state.get("errors", []))
        if statuses.get("log_collection") == "failed":
            statuses["threat_detection"] = "skipped"
            return {"statuses": statuses, "errors": errors, "detection": None, "alerts": []}
        request = DetectionRequest(data_mode=DataMode(state["data_mode"]), job_ids=state.get("job_ids") or [],
                                   since=state.get("since"), until=state.get("until"))  # type: ignore[arg-type]
        agent = ThreatDetectionAgent(self.settings)
        self._emit("agent_started", state["execution_id"], agent="threat_detection")
        with self.session_factory() as session:
            try:
                message = _envelope(agent.execute(request, session, uuid.UUID(state["execution_id"]),
                                                  input_reference=f"workflow:{state['execution_id']}"))
                session.commit()
            except ValidationError as error:
                session.rollback()
                statuses["threat_detection"] = "invalid"
                errors.append(f"threat_detection: invalid message ({error.error_count()} error(s))")
                return {"statuses": statuses, "errors": errors, "detection": None, "alerts": []}
        statuses["threat_detection"] = message.status
        self._emit("agent_finished", state["execution_id"], agent="threat_detection", status=message.status)
        if message.status != "succeeded":
            errors.append(f"threat_detection: {message.error}")
            return {"statuses": statuses, "errors": errors, "detection": None, "alerts": []}
        for alert_id in message.payload["alert_ids"]:
            self._emit("alert_created", state["execution_id"], alert_id=alert_id)
        return {"statuses": statuses, "errors": errors, "detection": message.payload}

    def _process_alerts(self, state: RunState) -> RunState:
        results = []
        for alert_id in (state.get("detection") or {}).get("alert_ids", []):
            outcome = self.alert_graph.invoke({"execution_id": state["execution_id"], "alert_id": alert_id,
                                               "statuses": {}, "errors": []})
            results.append({"alert_id": alert_id, "statuses": outcome.get("statuses", {}),
                            "errors": outcome.get("errors", []),
                            "decision": (outcome.get("decision") or {}).get("result"),
                            "trust_score": ((outcome.get("trust") or {}).get("result") or {}).get("trust_score"),
                            "incident_id": (outcome.get("response") or {}).get("incident_id"),
                            "report_id": (outcome.get("report") or {}).get("report_id"),
                            "knowledge": (outcome.get("knowledge") or {}).get("status"),
                            "graph": outcome.get("statuses", {}).get("graph")})
            self._emit("alert_processed", state["execution_id"], alert_id=alert_id,
                       decision=results[-1]["decision"], incident_id=results[-1]["incident_id"])
        return {"alerts": results}

    def _build_run_graph(self) -> Any:
        graph = StateGraph(RunState)
        graph.add_node("collect", self._collect)
        graph.add_node("detect", self._detect)
        graph.add_node("process_alerts", self._process_alerts)
        graph.add_edge(START, "collect")
        graph.add_edge("collect", "detect")
        graph.add_edge("detect", "process_alerts")
        graph.add_edge("process_alerts", END)
        return graph.compile()

    def run(self, data_mode: DataMode, job_ids: list[int] | None = None, since: datetime | None = None,
            until: datetime | None = None) -> dict[str, Any]:
        execution_id = str(uuid.uuid4())
        self._emit("workflow_started", execution_id, data_mode=data_mode.value, job_ids=job_ids or [])
        state = self.run_graph.invoke({"execution_id": execution_id, "data_mode": data_mode.value,
                                       "job_ids": job_ids or [], "since": since, "until": until,
                                       "statuses": {}, "errors": []})
        summary = {"execution_id": execution_id, "data_mode": data_mode.value, "collection": state.get("collection"),
                   "statuses": state.get("statuses", {}), "errors": state.get("errors", []),
                   "detection": {k: (state.get("detection") or {}).get(k) for k in
                                 ("alerts_created", "duplicates_skipped", "complete", "events_considered")},
                   "alerts": state.get("alerts", [])}
        self._emit("workflow_finished", execution_id, alerts=len(summary["alerts"]),
                   errors=len(summary["errors"]))
        return summary

