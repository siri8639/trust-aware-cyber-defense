"""Phase 3.3.3: the Threat Detection Agent and /detection API over events stored by the real ingestion path."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from app.agents.detection_agent import DetectionRequest, ThreatDetectionAgent
from app.detection import rules_engine
from app.models import Alert, AgentExecution, EvidenceItem
from app.models.enums import DataMode
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name

SAMPLES = [("sample_traffic.pcap", "pcap"), ("conn.log", "zeek"), ("ssh.json", "zeek"), ("eve.json", "suricata"),
           ("events.json", "json")]


def ingest(api: Api, folder: Path, mode: str = "demo") -> list[int]:
    ids = []
    for name, source_type in SAMPLES:
        response = api.upload("ana", (folder / name).read_bytes(), source_type, name, data_mode=mode)
        assert response.status_code == 202, response.text
        ids.append(response.json()["job"]["id"])
    for job_id in ids:
        assert api.wait(job_id)["status"] == "completed"
    return ids


def run(api: Api, who: str = "ana", **body: Any) -> Any:
    return api.client.post(f"{API}/detection/run", json=body, headers=api.h(who))


def test_detection_over_all_samples(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    response = run(api, data_mode="demo", job_ids=jobs)
    assert response.status_code == 200, response.text
    message = response.json()
    assert message["status"] == "succeeded" and message["sender_agent"] == "threat_detection"
    result = message["payload"]
    assert result["alerts_created"] == 5 and result["duplicates_skipped"] == 0
    assert result["events_considered"] == 45 + 43 + 12 + 5 + 6 and result["events_without_time"] == 1
    statuses = {d["detector"]: d["status"] for d in result["detectors"]}
    assert statuses.pop("ml_classifier") == "unavailable" and set(statuses.values()) == {"ok"}
    assert result["complete"] is False  # an unavailable detector means this is not a "clean" result

    alerts = api.client.get(f"{API}/detection/alerts", params={"limit": 50}, headers=api.h("ana")).json()
    got = sorted((a["category"], a["detector_id"], a["detection_source"], a["detection_confidence"], a["severity"])
                 for a in alerts["items"])
    assert got == [("brute_force", "rule_engine", "zeek", 0.9116, "high"),
                   ("port_scan", "rule_engine", "pcap", 0.6464, "low"),
                   ("port_scan", "rule_engine", "zeek", 0.6464, "low"),
                   ("port_scan", "suricata", "suricata", 0.7, "low"),
                   ("sql_injection", "suricata", "suricata", 0.9, "high")]
    assert {a["data_mode"] for a in alerts["items"]} == {"demo"}
    assert all(a["confidence_basis"]["provisional"] and a["severity_basis"]["provisional"] for a in alerts["items"])

    with api.session_factory() as session:
        # PCAP and Zeek scan alerts share 30 roots; ssh 12; Suricata 3 + 1: 46 independent observations.
        assert session.scalar(select(func.count()).select_from(EvidenceItem)) == 46
        execution = session.scalars(select(AgentExecution).where(AgentExecution.agent_name == "threat_detection")).one()
        assert execution.input_reference.startswith("demo|jobs:")
    assert "detection.run" in api.audit()

    again = run(api, data_mode="demo", job_ids=jobs).json()["payload"]
    assert (again["alerts_created"], again["duplicates_skipped"]) == (0, 5)  # reruns never duplicate alerts


def test_viewer_sees_masked_alerts_and_cannot_run(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    run(api, data_mode="demo", job_ids=jobs)
    assert run(api, "vic", data_mode="demo", job_ids=jobs).status_code == 403
    scan = api.client.get(f"{API}/detection/alerts", params={"category": "port_scan", "detector_id": "rule_engine"},
                          headers=api.h("vic")).json()["items"][0]
    assert scan["masked"] is True and scan["entity"]["destination_ip"] == "10.0.x.x"
    assert scan["entity"]["source_ip"] == "203.0.113.7" and scan["event_ids"] is None  # lists carry no refs
    detail = api.client.get(f"{API}/detection/alerts/{scan['id']}", headers=api.h("ana")).json()
    assert detail["entity"]["destination_ip"] == "10.0.0.20" and len(detail["event_ids"]) == 30
    assert len(detail["evidence_root_ids"]) == 30 and detail["measurement"]["ports"] == list(range(20, 50))
    stats = api.client.get(f"{API}/detection/statistics", headers=api.h("vic")).json()
    assert stats["total"] == 5 and stats["by_category"] == {"port_scan": 3, "brute_force": 1, "sql_injection": 1}
    assert api.client.get(f"{API}/detection/alerts/99999", headers=api.h("vic")).status_code == 404


def test_scope_and_validation(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    wrong_mode = run(api, data_mode="uploaded", job_ids=jobs).json()
    assert wrong_mode["status"] == "failed" and "no events of this data mode" in wrong_mode["error"]
    # A time range around the SSH sessions only (10:00:19 to 10:00:45): just the brute force.
    ranged = run(api, data_mode="demo", since="2026-11-30T10:00:19Z", until="2026-11-30T10:00:45Z").json()
    categories = {a["category"] for a in api.client.get(
        f"{API}/detection/alerts", params={"execution_id": ranged["execution_id"]}, headers=api.h("ana")).json()["items"]}
    assert categories == {"brute_force"}
    for bad in ({"data_mode": "demo"}, {"data_mode": "demo", "since": "2026-11-30T10:00:00Z"},
                {"data_mode": "demo", "since": "2026-11-30T11:00:00Z", "until": "2026-11-30T10:00:00Z"},
                {"data_mode": "demo", "job_ids": [1], "extra": 1}):
        assert run(api, **bad).status_code == 422
    assert api.client.get(f"{API}/detection/alerts", params={"execution_id": "nope"},
                          headers=api.h("ana")).status_code == 422


def test_failing_detector_is_reported_and_others_still_store(make_api: Callable[..., Api], sample_dir: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)

    def broken(records: Any, ctx: Any) -> list:
        raise RuntimeError("bug in the port-scan detector")

    monkeypatch.setitem(rules_engine.WINDOWED_DETECTORS, "port_scan", broken)
    result = run(api, data_mode="demo", job_ids=jobs).json()["payload"]
    port_scan = next(d for d in result["detectors"] if d["detector"] == "port_scan")
    assert (port_scan["status"], port_scan["error"]) == ("failed", "RuntimeError")
    assert result["complete"] is False and result["alerts_created"] == 3  # brute force + 2 Suricata


def test_bad_rule_file_limits_and_critical_assets(make_api: Callable[..., Api], sample_dir: Path,
                                                  tmp_path: Path) -> None:
    bad = tmp_path / "rules.yaml"
    bad.write_text("version: 1\n", encoding="utf-8")
    api = make_api(detection_rules_file=bad)
    jobs = ingest(api, sample_dir)
    message = run(api, data_mode="demo", job_ids=jobs).json()
    assert message["status"] == "failed" and message["error"].startswith("invalid rule file rules.yaml")

    capped = make_api(api.engine, detection_max_events=50)
    message = run(capped, data_mode="demo", job_ids=jobs).json()
    assert message["status"] == "failed" and "more than 50 events" in message["error"]

    critical = make_api(api.engine, critical_assets="10.0.0.20")
    run(critical, data_mode="demo", job_ids=jobs)
    with critical.session_factory() as session:
        scans = session.scalars(select(Alert).where(Alert.rule_id == "port_scan")).all()
        assert {a.severity.value for a in scans} == {"medium"}  # low + critical-asset escalation
        assert all("critical-asset" in a.severity_basis["escalations"][0] for a in scans)


def test_agent_records_its_execution(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    jobs = ingest(api, sample_dir)
    with api.session_factory() as session:
        message = ThreatDetectionAgent(api.settings).execute(
            DetectionRequest(data_mode=DataMode.DEMO, job_ids=jobs), session, input_reference="test")
        session.commit()
        execution = session.scalars(select(AgentExecution).where(
            AgentExecution.execution_id == message.execution_id)).one()
        assert execution.status.value == "succeeded" and execution.output_hash and execution.input_hash
        assert set(message.evidence_refs) == {f"alert:{i}" for i in message.payload["alert_ids"]}
