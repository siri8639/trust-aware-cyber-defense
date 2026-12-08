"""Phase 3.6: Decision and Response agents, incidents and feedback, over the real pipeline and database.

The executor's subprocess runner is replaced by a recorder (app.state.response_runner): the five-condition
gate, the commands and every status change are real; only the final `docker exec` is not run here.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from app.config import ConfigurationError, ResponseMode
from app.intel import providers as providers_module
from app.intel import service as intel_service
from app.models import AgentExecution, TrustEvaluation, TrustWeightSet
from app.models.enums import AgentStatus, ConfidenceStatus
from test_detection_agent import ingest, run
from test_intel_agent import alerts_by, assess, intel_transport, vt_json, otx_json
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name
from test_trust_agent import make_alert

ATTACKER = "45.33.32.156"


@pytest.fixture(autouse=True)
def fresh_limiters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(providers_module, "RETRY_PAUSE_SECONDS", 0)
    monkeypatch.setattr(intel_service, "_limiters", {})


def full_chain(api: Api, alert_id: int) -> dict[str, Any]:
    assert assess(api, alert_id).json()["status"] == "succeeded"
    assert api.client.post(f"{API}/trust/evaluate/{alert_id}", headers=api.h("ana")).json()["status"] == "succeeded"
    response = api.client.post(f"{API}/response/decide/{alert_id}", headers=api.h("ana"))
    assert response.status_code == 200, response.text
    return response.json()


def fresh_brute_force(api: Api) -> int:
    """Zeek ssh records from a public address, timestamped now: a high-severity brute force."""
    now = datetime.now(timezone.utc)
    lines = [json.dumps({"ts": (now - timedelta(seconds=60 - i * 2)).timestamp(), "uid": f"C{i}", "id.orig_h": ATTACKER,
                         "id.orig_p": 52000 + i, "id.resp_h": "10.0.0.22", "id.resp_p": 22, "auth_success": i == 11,
                         "auth_attempts": 3}) for i in range(12)]
    job = api.upload("ana", ("\n".join(lines) + "\n").encode(), "zeek", "ssh.json").json()["job"]["id"]
    api.wait(job)
    run(api, data_mode="uploaded", job_ids=[job])
    return alerts_by(api, category="brute_force")[0]["id"]


def keyed_api(make_api: Callable[..., Api], **overrides: Any) -> Api:
    api = make_api(virustotal_api_key=SecretStr("vt"), otx_api_key=SecretStr("otx"), **overrides)
    api.client.app.state.intel_transport = intel_transport(vt=lambda ip: vt_json(20),
                                                           otx=lambda ip: otx_json(12, ["scanner"]))[0]
    return api


# --- Demo samples ------------------------------------------------------------------------


def test_demo_pipeline_decisions(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    brute = alerts_by(api, category="brute_force")[0]
    result = full_chain(api, brute["id"])
    decision = result["decision"]["payload"]
    # High severity; old demo data has freshness ~0, so trust stays below 75: R7 escalate.
    assert (decision["result"]["rule_id"], decision["result"]["action"]) == ("R7", "escalate")
    assert 50 <= decision["inputs"]["trust_score"] < 75 and decision["inputs"]["coverage"] == 0.7
    response = result["response"]["payload"]
    assert [(a["type"], a["execution"]) for a in response["actions"]] == [("notify_admin", "executed"),
                                                                         ("update_status", "executed")]
    incident = api.client.get(f"{API}/incidents/{response['incident_id']}", headers=api.h("vic")).json()
    assert incident["incident_status"] == "investigating" and incident["decision"] == "escalate"
    assert incident["decisions"][0]["rule_id"] == "R7"

    scan = next(a for a in alerts_by(api, category="port_scan") if a["detection_source"] == "pcap")
    assert full_chain(api, scan["id"])["decision"]["payload"]["result"]["rule_id"] == "R8"  # low severity: warn
    assert "response.decide" in api.audit()


def test_r0_when_upstream_results_are_missing(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    alert = alerts_by(api, category="sql_injection")[0]
    result = api.client.post(f"{API}/response/decide/{alert['id']}", headers=api.h("ana")).json()["decision"]["payload"]
    assert result["result"]["rule_id"] == "R0" and result["inputs"]["pipeline_complete"] is False
    assert "threat analysis has not run for this alert" in result["result"]["reasons"][0]
    assess(api, alert["id"])
    api.client.post(f"{API}/trust/evaluate/{alert['id']}", headers=api.h("ana"))
    assess(api, alert["id"])  # a newer assessment makes the trust evaluation out of date
    stale = api.client.post(f"{API}/response/decide/{alert['id']}", headers=api.h("ana")).json()["decision"]["payload"]
    assert stale["result"]["rule_id"] == "R0" and "older than the latest threat assessment" in stale["result"]["reasons"][0]


def test_deprioritized_alert_is_kept_and_gets_no_actions(make_api: Callable[..., Api]) -> None:
    api = make_api()
    with api.session_factory() as session:
        alert = make_alert(session, roots=["9" * 64], source="pcap")
        session.add(AgentExecution(execution_id=uuid.uuid4(), agent_name="threat_analysis",
                                   agent_version="1", input_reference=f"alert:{alert.id}", status=AgentStatus.SUCCEEDED,
                                   output={"status": "succeeded"}))
        session.flush()
        weights = session.query(TrustWeightSet).first()
        if weights is None:
            from app.trust.config import load_trust_config, sync_weight_set
            weights = sync_weight_set(session, load_trust_config())
        session.add(TrustEvaluation(alert_id=alert.id, trust_score=18, coverage=0.7,
                                    confidence_status=ConfidenceStatus.NOT_QUANTIFIED, flags=["unknown_source"],
                                    weight_set_id=weights.id, factor_basis={}, explanation="test", input_hash="0" * 64,
                                    detection_confidence=0.7, evidence_quality=0.5,
                                    created_at=datetime.now(timezone.utc) + timedelta(seconds=1)))
        session.commit()
        alert_id = alert.id
    result = api.client.post(f"{API}/response/decide/{alert_id}", headers=api.h("ana")).json()
    assert result["decision"]["payload"]["result"]["rule_id"] == "R4"
    assert result["response"]["payload"] == {"decision_id": result["decision"]["payload"]["decision_id"],
                                             "incident_id": None, "mode": "simulation", "actions": []}
    listed = api.client.get(f"{API}/detection/alerts", params={"status": "deprioritized_pending_review"},
                            headers=api.h("vic")).json()
    assert [a["id"] for a in listed["items"]] == [alert_id]  # still there, under its filter


# --- Recommend blocking through the three response modes -----------------------------------


def test_block_in_simulation_and_dry_run(make_api: Callable[..., Api]) -> None:
    api = keyed_api(make_api)
    alert_id = fresh_brute_force(api)
    result = full_chain(api, alert_id)
    decision = result["decision"]["payload"]
    assert (decision["result"]["rule_id"], decision["result"]["action"]) == ("R6", "recommend_block")
    assert decision["inputs"]["trust_score"] >= 75 and decision["inputs"]["source_external"] is True
    block = result["response"]["payload"]["actions"][0]
    assert (block["type"], block["target"], block["execution"]) == ("block_ip", ATTACKER, "simulated")
    assert "no command was built" in block["result"]["note"]

    dry = keyed_api(make_api, response_mode=ResponseMode.DRY_RUN, response_lab_cidrs="45.33.32.0/24",
                    response_executor_container="lab-fw")
    alert_id = fresh_brute_force(dry)
    block = full_chain(dry, alert_id)["response"]["payload"]["actions"][0]
    assert block["execution"] == "dry_run_ready" and block["result"]["scope_problems"] == []
    assert block["result"]["commands"] == [["docker", "exec", "lab-fw", "iptables", "-I", "INPUT", "-s", ATTACKER,
                                            "-j", "DROP"]]


def test_authorized_execution_needs_all_five_conditions(make_api: Callable[..., Api],
                                                        make_settings: Callable[..., Any]) -> None:
    ran: list[list[str]] = []

    def runner(command: list[str], **kwargs: Any) -> SimpleNamespace:
        assert kwargs["shell"] is False
        ran.append(command)
        return SimpleNamespace(returncode=0, stderr="")

    def chain(**overrides: Any) -> tuple[Api, int]:
        api = keyed_api(make_api, response_mode=ResponseMode.AUTHORIZED, response_execution_enabled=True, **overrides)
        api.client.app.state.response_runner = runner
        block = full_chain(api, fresh_brute_force(api))["response"]["payload"]["actions"][0]
        assert (block["authorization"], block["execution"]) == ("pending", "pending")
        return api, block["id"]

    def approve(api: Api, action_id: int, who: str = "adm") -> Any:
        return api.client.post(f"{API}/response/actions/{action_id}/approve", headers=api.h(who))

    good = dict(response_lab_cidrs="45.33.32.0/24", response_executor="docker_iptables",
                response_executor_container="lab-fw")
    api, action_id = chain(**good)
    preview = api.client.get(f"{API}/response/actions/{action_id}/preview", headers=api.h("ana")).json()
    assert preview["still_needed_before_execution"] == ["no admin approval"]
    assert approve(api, action_id, "ana").status_code == 403  # analysts cannot approve
    done = approve(api, action_id).json()
    assert (done["authorization_status"], done["execution_status"]) == ("approved", "executed")
    assert ran == [["docker", "exec", "lab-fw", "iptables", "-I", "INPUT", "-s", ATTACKER, "-j", "DROP"]]
    assert approve(api, action_id).status_code == 409 and "response.approved" in api.audit()

    for overrides, problem in [
        ({**good, "response_lab_cidrs": "10.99.0.0/16"}, "target is outside the configured lab ranges"),
        ({**good, "response_protected_targets": ATTACKER}, "target is on the protected list"),
        ({**good, "response_executor": "none"}, "no executor is configured"),
    ]:
        before = len(ran)
        api, action_id = chain(**overrides)
        refused = approve(api, action_id).json()
        assert refused["execution_status"] == "refused" and any(problem in p for p in refused["result"]["refused"])
        assert len(ran) == before  # nothing ran

    with pytest.raises(ConfigurationError, match="RESPONSE_EXECUTION_ENABLED"):  # authorized needs execution enabled
        make_settings(response_mode="authorized", response_execution_enabled=False)
    api, action_id = chain(**good)
    rejected = api.client.post(f"{API}/response/actions/{action_id}/reject", headers=api.h("adm")).json()
    assert (rejected["authorization_status"], rejected["execution_status"]) == ("rejected", "refused")


# --- Incidents and feedback ----------------------------------------------------------------


def test_incidents_feedback_corrections_and_voids(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    alert = alerts_by(api, category="brute_force")[0]
    incident_id = full_chain(api, alert["id"])["response"]["payload"]["incident_id"]
    post = lambda body, who="ana": api.client.post(f"{API}/incidents/{incident_id}/feedback", json=body,  # noqa: E731
                                                   headers=api.h(who))

    assert post({"feedback_type": "true_positive"}, "vic").status_code == 403
    first = post({"feedback_type": "true_positive", "comments": "confirmed with host logs"}).json()
    assert first["verified"] is True and first["alert_status"] == "confirmed_true_positive"
    assert post({"feedback_type": "true_positive"}).status_code == 409
    corrected = post({"feedback_type": "false_positive"}).json()
    assert corrected["alert_status"] == "confirmed_false_positive"
    detail = api.client.get(f"{API}/incidents/{incident_id}", headers=api.h("vic")).json()
    assert [(f["feedback_type"], f["voided"]) for f in detail["feedback"]] == [("true_positive", True),
                                                                              ("false_positive", False)]
    sources = api.client.get(f"{API}/trust/sources", headers=api.h("vic")).json()
    assert sources == [{"detector_id": "rule_engine", "rule_id": "brute_force", "rule_version": "1",
                        "true_positives": 0, "false_positives": 1, "verified_outcomes": 1, "precision_estimate": None}]

    void_url = f"{API}/incidents/feedback/{corrected['id']}/void"
    assert api.client.post(void_url, json={"reason": "entered by mistake"}, headers=api.h("ana")).status_code == 403
    assert api.client.post(void_url, json={"reason": "entered by mistake"}, headers=api.h("adm")).json()["voided"]
    assert api.client.get(f"{API}/trust/sources", headers=api.h("vic")).json() == []
    assert {"feedback.recorded", "feedback.corrected", "feedback.voided"} <= set(api.audit())

    status = api.client.patch(f"{API}/incidents/{incident_id}/status", json={"status": "contained"},
                              headers=api.h("ana")).json()
    assert status["incident_status"] == "contained"
    assert api.client.patch(f"{API}/incidents/{incident_id}/legal-hold", json={"legal_hold": True},
                            headers=api.h("ana")).status_code == 403
    assert api.client.patch(f"{API}/incidents/{incident_id}/legal-hold", json={"legal_hold": True},
                            headers=api.h("adm")).json()["legal_hold"] is True
    listed = api.client.get(f"{API}/incidents", params={"status": "contained"}, headers=api.h("vic")).json()
    assert [i["id"] for i in listed["items"]] == [incident_id]
    policy = api.client.get(f"{API}/response/policy", headers=api.h("vic")).json()
    assert policy["policy_version"] == "1.0.0" and [r["id"] for r in policy["rules"]][-1] == "R9"
    created = api.client.post(f"{API}/incidents", json={"alert_id": alert["id"]}, headers=api.h("ana")).json()
    assert created["id"] == incident_id  # an alert keeps its incident
