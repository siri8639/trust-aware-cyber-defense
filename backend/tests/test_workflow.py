"""Phase 3.9: the LangGraph workflow joining the seven agents, failure paths, execution records and replay."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, update

from app.agents.analysis_agent import ThreatAnalysisAgent
from app.agents.decision_agent import DecisionAgent
from app.agents.response_agent import ResponseAgent
from app.agents.trust_agent import TrustEvaluationAgent
from app.models import AgentExecution, Alert, Decision, TrustEvaluation
from app.schemas.messages import AgentMessage
from test_detection_agent import ingest
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name

SAFE_ACTIONS = {"investigate"}


def run_workflow(api: Api, jobs: list[int], mode: str = "demo") -> dict[str, Any]:
    response = api.client.post(f"{API}/workflow/run", json={"data_mode": mode, "job_ids": jobs}, headers=api.h("ana"))
    assert response.status_code == 200, response.text
    return response.json()


def test_full_workflow_over_the_samples(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    events: list[dict[str, Any]] = []
    api.client.app.state.publish_event = events.append
    jobs = ingest(api, sample_dir)
    summary = run_workflow(api, jobs)
    assert summary["statuses"] == {"log_collection": "succeeded", "threat_detection": "succeeded"}
    assert summary["errors"] == [] and summary["detection"]["alerts_created"] == 5 and len(summary["alerts"]) == 5
    decisions = {}
    for alert in summary["alerts"]:
        statuses = alert["statuses"]
        assert statuses["threat_analysis"] == statuses["trust_evaluation"] == statuses["decision"] == "succeeded"
        assert statuses["graph"] == "degraded"  # no Neo4j in the test environment: recorded, not hidden
        assert statuses["knowledge_retrieval"] == "empty"  # hermetic test knowledge base: nothing loaded
        decisions[alert["alert_id"]] = alert["decision"]["rule_id"]
        if alert["incident_id"]:
            assert statuses["response"] == statuses["report_generation"] == "succeeded" and alert["report_id"]
    assert sorted(decisions.values()) == ["R7", "R7", "R8", "R8", "R8"]  # brute force + SQLi escalate; scans warn

    execution_id = summary["execution_id"]
    with api.session_factory() as session:
        names = session.scalars(select(AgentExecution.agent_name).where(
            AgentExecution.execution_id == uuid.UUID(execution_id))).all()
        assert set(names) == {"threat_detection", "threat_analysis", "trust_evaluation", "decision", "response",
                              "report_generation"} and names.count("threat_analysis") == 5
        assert {a.execution_id for a in session.scalars(select(Alert))} == {uuid.UUID(execution_id)}
    uploads = [e for e in events if e["type"] == "job_completed"]  # published by the upload route, before the run
    assert uploads and all(e["status"] == "succeeded" for e in uploads)
    assert events[:len(uploads)] == uploads
    run_events = events[len(uploads):]
    kinds = [e["type"] for e in run_events]
    assert kinds[0] == "workflow_started" and kinds[-1] == "workflow_finished"
    assert kinds.count("alert_created") == 5 and kinds.count("alert_processed") == 5
    assert all(e["execution_id"] == execution_id for e in run_events)

    listed = api.client.get(f"{API}/workflow/executions", headers=api.h("vic")).json()
    assert listed[0]["execution_id"] == execution_id and listed[0]["failed"] is False
    detail = api.client.get(f"{API}/workflow/executions/{execution_id}", headers=api.h("vic")).json()
    assert len(detail["agents"]) == 1 + 5 * 3 + 2 * 5 - sum(1 for a in summary["alerts"] if not a["incident_id"]) * 2
    agents = {a["agent"]: a for a in api.client.get(f"{API}/system/agents", headers=api.h("vic")).json()}
    assert list(agents) == ["log_collection", "threat_detection", "threat_analysis", "trust_evaluation", "decision",
                            "response", "report_generation"]
    assert agents["log_collection"]["runs_24h"] == 5 and agents["threat_analysis"]["runs_24h"] == 5
    assert "workflow.run" in api.audit()


def test_replay_matches_then_reports_tampering(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    execution_id = run_workflow(api, ingest(api, sample_dir))["execution_id"]
    assert api.client.get(f"{API}/workflow/replay/{execution_id}", headers=api.h("ana")).status_code == 403
    clean = api.client.get(f"{API}/workflow/replay/{execution_id}", headers=api.h("adm")).json()
    assert clean["ok"] is True and clean["replayed"] == 10 and clean["mismatches"] == 0
    assert all(r["matches"] for r in clean["trust_evaluations"] + clean["decisions"])

    with api.session_factory() as session:
        evaluation = session.scalars(select(TrustEvaluation).order_by(TrustEvaluation.id)).first()
        session.execute(update(TrustEvaluation).where(TrustEvaluation.id == evaluation.id).values(trust_score=99.99))
        decision = session.scalars(select(Decision).order_by(Decision.id)).first()
        session.execute(update(Decision).where(Decision.id == decision.id).values(rule_id="R9"))
        session.commit()
    tampered = api.client.get(f"{API}/workflow/replay/{execution_id}", headers=api.h("adm")).json()
    assert tampered["ok"] is False and tampered["mismatches"] == 2
    bad_trust = next(r for r in tampered["trust_evaluations"] if not r["matches"])
    assert bad_trust["checks"]["trust_score"] is False and bad_trust["stored_score"] == 99.99
    bad_decision = next(r for r in tampered["decisions"] if not r["matches"])
    assert bad_decision["checks"] == {"rule_id": True, "action": True, "input_hash": True, "stored_row": False}
    with api.session_factory() as session:  # reported, never corrected
        assert float(session.get(TrustEvaluation, evaluation.id).trust_score) == 99.99
    assert api.client.get(f"{API}/workflow/replay/not-a-uuid", headers=api.h("adm")).status_code == 422


def _decisions(summary: dict[str, Any]) -> set[str]:
    return {a["decision"]["action"] for a in summary["alerts"] if a["decision"]}


def test_upstream_failure_forces_investigate(make_api: Callable[..., Api], sample_dir: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def broken(self: Any, data: Any, session: Any, execution_id: Any) -> Any:
        raise RuntimeError("intel parser crashed")

    monkeypatch.setattr(ThreatAnalysisAgent, "run", broken)
    summary = run_workflow(api, jobs)
    assert all(a["statuses"]["threat_analysis"] == "failed" for a in summary["alerts"])
    assert {a["decision"]["rule_id"] for a in summary["alerts"]} == {"R0"} and _decisions(summary) == SAFE_ACTIONS


def test_invalid_message_stops_the_branch_and_forces_investigate(make_api: Callable[..., Api], sample_dir: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def malformed(self: Any, data: Any, session: Any, execution_id: Any = None, input_reference: Any = None) -> Any:
        return AgentMessage.model_construct(message_id=uuid.uuid4(), execution_id=execution_id,
                                            sender_agent="Trust Agent!", schema_version="1.0", status="succeeded",
                                            payload={}, evidence_refs=[], error=None, created_at=None)

    monkeypatch.setattr(TrustEvaluationAgent, "execute", malformed)
    summary = run_workflow(api, jobs)
    for alert in summary["alerts"]:
        assert alert["statuses"]["trust_evaluation"] == "invalid"
        assert any("trust_evaluation: invalid message" in e for e in alert["errors"])
    assert _decisions(summary) == SAFE_ACTIONS


def test_decision_failure_defaults_to_investigate(make_api: Callable[..., Api], sample_dir: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def crash(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("policy engine down")

    monkeypatch.setattr(DecisionAgent, "execute", crash)
    summary = run_workflow(api, jobs)
    assert _decisions(summary) == SAFE_ACTIONS
    with api.session_factory() as session:
        rows = session.scalars(select(Decision)).all()
        assert len(rows) == 5 and {(r.action.value, r.rule_id) for r in rows} == {("investigate", "R0")}
        assert all("decision agent failed" in r.reasons[0] for r in rows)


def test_response_failure_is_recorded_and_not_retried(make_api: Callable[..., Api], sample_dir: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def broken(self: Any, data: Any, session: Any, execution_id: Any) -> Any:
        raise RuntimeError("executor exploded")

    monkeypatch.setattr(ResponseAgent, "run", broken)
    summary = run_workflow(api, jobs)
    assert all(a["statuses"]["response"] == "failed" for a in summary["alerts"])
    assert all(a["statuses"]["report_generation"] == "skipped" for a in summary["alerts"])  # no incident to report
    with api.session_factory() as session:
        runs = session.scalars(select(AgentExecution).where(AgentExecution.agent_name == "response")).all()
        assert len(runs) == 5 and {r.status.value for r in runs} == {"failed"}  # one attempt each


def test_unusable_batch_stops_before_detection(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    summary = run_workflow(api, jobs + [999999], mode="demo")
    assert summary["statuses"] == {"log_collection": "failed", "threat_detection": "skipped"}
    assert "missing [999999]" in summary["errors"][0] and summary["alerts"] == []
    other_mode = run_workflow(api, jobs, mode="uploaded")
    assert other_mode["statuses"]["log_collection"] == "failed"
    assert api.client.post(f"{API}/workflow/run", json={"data_mode": "demo"}, headers=api.h("ana")).status_code == 422
    assert api.client.post(f"{API}/workflow/run", json={"data_mode": "demo", "job_ids": jobs},
                           headers=api.h("vic")).status_code == 403


def test_dashboard_counts_are_split_by_data_mode(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run_workflow(api, ingest(api, sample_dir))
    summary = api.client.get(f"{API}/dashboard/summary", headers=api.h("vic")).json()
    assert summary["events_by_data_mode"] == {"demo": 111} and summary["alerts_by_data_mode"] == {"demo": 5}
    assert summary["open_incidents"] == 5 and summary["reports"] == 5 and summary["confidence"] == "not yet quantified"
    dist = api.client.get(f"{API}/dashboard/distributions", params={"data_mode": "demo"}, headers=api.h("vic")).json()
    assert dist["attack_categories"] == {"port_scan": 3, "brute_force": 1, "sql_injection": 1}
    assert dist["evaluated_alerts"] == 5 and sum(dist["trust_bands"].values()) == 5
    assert api.client.get(f"{API}/dashboard/distributions", params={"data_mode": "uploaded"},
                          headers=api.h("vic")).json()["evaluated_alerts"] == 0
    trends = api.client.get(f"{API}/dashboard/trends", params={"days": 3}, headers=api.h("vic")).json()
    assert sum(a["count"] for a in trends["alerts"]) == 5
    assert trends["events"] == []  # the demo events happened on 2026-11-30, outside a 3-day window
