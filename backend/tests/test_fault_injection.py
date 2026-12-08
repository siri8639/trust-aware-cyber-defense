"""Phase 6 fault injection (design: "Metrics" > Failure handling, and threat-model row "Database or external
service failure"). Each test injects one of the five named faults into the real workflow and checks that it
is handled exactly as the design requires:

- intel timeout:     provider marked unavailable, reputation missing (never filled), coverage drops, run continues
- agent exception:   the branch stops and the decision is R0 Investigate (also tests/test_workflow.py)
- invalid message:   the envelope is rejected and the decision is Investigate (also tests/test_workflow.py)
- Neo4j down:        degraded mode recorded, graph history treated as missing, decisions still made
- Postgres down:     processing stops and reports (503); nothing is decided without stored inputs; retry works

The fault-handling share reported in docs/test_report.md is the count of these tests that pass.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import Engine, func, select, text

from app.agents.analysis_agent import ThreatAnalysisAgent
from app.agents.trust_agent import TrustEvaluationAgent
from app.models import Decision, ResponseAction, TrustEvaluation
from test_detection_agent import ingest
from test_intel_agent import KEYS, intel_transport, no_retry_pause, outbound_scan, submit_events  # noqa: F401
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name


NETWORK_ACTIONS = {"firewall_rule", "block_ip", "isolate_device"}


def run_workflow(api: Api, jobs: list[int], mode: str = "demo") -> httpx.Response:
    return api.client.post(f"{API}/workflow/run", json={"data_mode": mode, "job_ids": jobs}, headers=api.h("ana"))


@contextmanager
def postgres_down(admin: Engine, database: str) -> Iterator[None]:
    """A real outage for one database: new connections are refused and open ones are terminated."""
    with admin.connect() as conn:
        conn.execute(text(f'ALTER DATABASE "{database}" ALLOW_CONNECTIONS false'))
        conn.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                          "WHERE datname = :db AND pid <> pg_backend_pid()"), {"db": database})
        conn.commit()
    try:
        yield
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'ALTER DATABASE "{database}" ALLOW_CONNECTIONS true'))
            conn.commit()


def counts(api: Api) -> dict[str, int]:
    with api.session_factory() as session:
        return {model.__tablename__: session.scalar(select(func.count()).select_from(model))
                for model in (TrustEvaluation, Decision, ResponseAction)}


# --- 1. Intel timeout -----------------------------------------------------------------------------


def test_intel_timeout_marks_providers_unavailable_and_lowers_coverage(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)

    def slow(_: str) -> httpx.Response:
        raise httpx.ReadTimeout("provider did not answer")

    api.client.app.state.intel_transport = intel_transport(vt=slow, otx=slow)[0]
    response = run_workflow(api, [submit_events(api, outbound_scan())], mode="uploaded")
    assert response.status_code == 200, response.text
    alerts = response.json()["alerts"]
    assert alerts
    for alert in alerts:
        assert alert["statuses"]["threat_analysis"] == "succeeded"  # a timeout is data, not a crash
        assert alert["statuses"]["trust_evaluation"] == alert["statuses"]["decision"] == "succeeded"
        assert alert["decision"]["rule_id"] != "R0"
    with api.session_factory() as session:
        for evaluation in session.scalars(select(TrustEvaluation)):
            assert evaluation.source_reputation is None  # never filled with a default
            assert evaluation.coverage < 1  # the missing factor's weight is not counted
            missing = evaluation.factor_basis["source_reputation"]
            assert missing["value"] is None and missing["missing_reason"]
    findings = api.client.get(f"{API}/intel/assessments/{alerts[0]['alert_id']}", headers=api.h("ana")).json()
    latest = findings[0] if isinstance(findings, list) else findings
    statuses = {(f["provider"], f["status"], f["reason"]) for f in latest["payload"]["findings"]}
    assert statuses == {("virustotal", "unavailable", "timeout"), ("otx", "unavailable", "timeout")}


# --- 2 and 3. Agent exception and invalid message ---------------------------------------------------


def test_agent_exception_forces_r0(make_api: Callable[..., Api], sample_dir: Path,
                                   monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def crash(*_: Any, **__: Any) -> Any:
        raise RuntimeError("injected fault")

    monkeypatch.setattr(TrustEvaluationAgent, "run", crash)
    body = run_workflow(api, jobs).json()
    assert body["alerts"]
    for alert in body["alerts"]:
        assert alert["statuses"]["trust_evaluation"] == "failed"
        assert (alert["decision"]["rule_id"], alert["decision"]["action"]) == ("R0", "investigate")
    with api.session_factory() as session:  # Investigate only records an alert for analysts; no network action
        kinds = {a.action_type.value for a in session.scalars(select(ResponseAction))}
    assert kinds and not kinds & NETWORK_ACTIONS


def test_invalid_message_is_rejected_and_forces_investigate(make_api: Callable[..., Api], sample_dir: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    original = ThreatAnalysisAgent.execute

    def bad_envelope(self: Any, *args: Any, **kwargs: Any) -> Any:
        message = original(self, *args, **kwargs)
        return message.model_copy(update={"schema_version": "9.9"})  # not a version the receiver accepts

    monkeypatch.setattr(ThreatAnalysisAgent, "execute", bad_envelope)
    body = run_workflow(api, jobs).json()
    assert body["alerts"]
    for alert in body["alerts"]:
        assert alert["statuses"]["threat_analysis"] == "invalid"
        assert alert["decision"]["action"] == "investigate"


# --- 4. Neo4j down ------------------------------------------------------------------------------------


def test_neo4j_down_is_degraded_and_decisions_still_made(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api(neo4j_uri="bolt://127.0.0.1:1")  # nothing listens on port 1
    body = run_workflow(api, ingest(api, sample_dir)).json()
    assert body["alerts"]
    for alert in body["alerts"]:
        assert alert["statuses"]["graph"] == "degraded"
        assert alert["statuses"]["decision"] == "succeeded" and alert["decision"]["rule_id"] != "R0"
    with api.session_factory() as session:
        for evaluation in session.scalars(select(TrustEvaluation)):
            history = evaluation.factor_basis["_context"]["graph_history"]  # treated as missing, never as "none"
            assert history["status"] == "unavailable" and history["reason"]
    status = api.client.get(f"{API}/graph/status", headers=api.h("ana")).json()
    assert status["available"] is False and status["reason"]


# --- 5. Postgres down -------------------------------------------------------------------------------


def test_postgres_down_stops_processing_and_reports(make_api: Callable[..., Api], sample_dir: Path,
                                                    scratch_database: Callable[..., Engine], db_admin: Engine) -> None:
    engine = scratch_database()
    api = make_api(engine)
    jobs = ingest(api, sample_dir)
    before = counts(api)
    with postgres_down(db_admin, engine.url.database):
        refused = run_workflow(api, jobs)
        assert refused.status_code == 503, refused.text
        error = refused.json()["error"]
        assert error["code"] == "database_unavailable" and error["request_id"]
        assert "nothing was processed" in error["message"] and refused.headers["Retry-After"] == "30"
        upload = api.upload("ana", (sample_dir / "eve.json").read_bytes(), "suricata", "eve.json")
        assert upload.status_code == 503  # the upload must be retried
        health = api.client.get(f"{API}/system/health").json()
        assert {s["name"]: s["status"] for s in health["services"]}["postgres"] == "unavailable"
    assert counts(api) == before  # nothing was decided or acted on during the outage
    retried = run_workflow(api, jobs)  # once Postgres is back, the same request works
    assert retried.status_code == 200, retried.text
    assert all(a["decision"] for a in retried.json()["alerts"])


def test_postgres_lost_during_a_run_decides_nothing_from_missing_inputs(
        make_api: Callable[..., Api], sample_dir: Path, scratch_database: Callable[..., Engine],
        db_admin: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = scratch_database()
    api = make_api(engine)
    jobs = ingest(api, sample_dir)
    original = ThreatAnalysisAgent.run
    outage: list[Any] = []

    def run_then_lose_the_database(self: Any, *args: Any, **kwargs: Any) -> Any:
        result = original(self, *args, **kwargs)
        if not outage:  # the database goes away after the first analysis
            outage.append(postgres_down(db_admin, engine.url.database))
            outage[0].__enter__()
        return result

    monkeypatch.setattr(ThreatAnalysisAgent, "run", run_then_lose_the_database)
    try:
        response = run_workflow(api, jobs)
    finally:
        if outage:
            outage[0].__exit__(None, None, None)
    assert outage, "the fault was not injected"
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "database_unavailable"
    with api.session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Decision)) == 0
        assert session.scalar(select(func.count()).select_from(ResponseAction)) == 0
