"""Phase 3.5: trust test cases 4-9 and the /trust API, against a real database.

Cases needing exact control over roots and windows build their alerts directly in the
database; the others use the real upload -> detection -> analysis pipeline.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.agents.trust_agent import TrustEvaluationAgent, TrustRequest
from app.intel import providers as providers_module
from app.intel import service as intel_service
from app.models import Alert, AnalystFeedback, ThreatIntelligence, TrustEvaluation, TrustWeightSet, User
from app.models.enums import AlertStatus, AttackCategory, DetectionMethod, FeedbackType, IntelMode, Severity
from app.trust.config import TrustConfigError, load_trust_config, sync_weight_set
from test_detection_agent import ingest, run
from test_intel_agent import alerts_by, assess, intel_transport, submit_events
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name

NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(autouse=True)
def fresh_limiters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(providers_module, "RETRY_PAUSE_SECONDS", 0)
    monkeypatch.setattr(intel_service, "_limiters", {})


def evaluate(api: Api, alert_id: int, as_of: datetime | None = None) -> dict[str, Any]:
    with api.session_factory() as session:
        message = TrustEvaluationAgent(api.settings).execute(TrustRequest(alert_id=alert_id, as_of=as_of), session)
        session.commit()
    assert message.status == "succeeded", message.error
    return message.payload["result"]


def make_alert(session: Any, *, category: AttackCategory = AttackCategory.PORT_SCAN, roots: list[str],
               detector: str = "rule_engine", source: str = "zeek", src: str = "203.0.113.70",
               dst: str = "10.0.0.70", start: datetime = NOW - timedelta(minutes=5), seconds: int = 30,
               rule_id: str | None = "port_scan", rule_version: str | None = "1", mode: str = "uploaded") -> Alert:
    alert = Alert(attack_type=category, severity=Severity.LOW, severity_basis={"provisional": True},
                  detection_confidence=0.7, confidence_basis={"provisional": True, "method": "test"},
                  detection_source=source, detection_method=DetectionMethod.RULE, detector_id=detector,
                  detector_version="t", rule_id=rule_id, rule_version=rule_version, evidence_root_ids=roots,
                  status=AlertStatus.NEW, created_at=start,
                  evidence={"data_mode": mode, "entity": {"source_ip": src, "destination_ip": dst},
                            "window_start": start.isoformat(), "window_end": (start + timedelta(seconds=seconds)).isoformat(),
                            "measurement": {}, "event_ids": [], "event_count": 1, "evidence_root_count": len(roots),
                            "flags": []})
    session.add(alert)
    session.flush()
    return alert


# --- Pipeline: the demo samples -------------------------------------------------------------


def test_demo_pipeline_trust(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    brute = alerts_by(api, category="brute_force")[0]
    assess(api, brute["id"])
    result = evaluate(api, brute["id"])
    factors = result["factors"]
    assert factors["source_reliability"] == 0.80 and factors["detection_confidence"] == 0.9116
    assert factors["source_reputation"] == 0.65  # mock intel counts on demo data
    assert factors["historical_detector_precision"] is None and factors["agent_consensus"] is None  # case 4
    assert "only 0 verified outcome(s)" in result["missing"]["historical_detector_precision"]
    eq = result["factor_basis"]["evidence_quality"]["basis"]
    assert (eq["completeness"], eq["observations"], eq["raw_retained"]) == (0.8, 1.0, 1.0)  # Zeek ssh: no protocol
    assert factors["evidence_quality"] == 0.9
    assert result["coverage"] == 0.7 and result["confidence_status"] == "not_quantified"

    # Case 5: the PCAP and Zeek scan alerts share roots and count once; Suricata's scan is a second root.
    pcap_scan = next(a for a in alerts_by(api, category="port_scan") if a["detection_source"] == "pcap")
    basis = evaluate(api, pcap_scan["id"])["factor_basis"]["agent_consensus"]
    assert basis["value"] == 1.0 and basis["basis"]["agreeing_groups"] == 2 and len(basis["basis"]["related_alerts"]) == 3


def test_case_4_5_6_roots_and_conflicts(make_api: Callable[..., Api]) -> None:
    api = make_api()
    with api.session_factory() as session:
        single = make_alert(session, roots=["a" * 64, "b" * 64])
        session.commit()
    result = evaluate(api, single.id)
    assert result["factors"]["agent_consensus"] is None  # case 4: one root group never gives 1.0
    assert "only one independent evidence root" in result["missing"]["agent_consensus"]

    with api.session_factory() as session:  # case 5: the ML model fires on the same flow
        make_alert(session, roots=["b" * 64], detector="ml_classifier", source="pcap", rule_id=None)
        session.commit()
    assert evaluate(api, single.id)["factors"]["agent_consensus"] is None

    with api.session_factory() as session:  # case 6: an independent root says DoS for the same entity
        make_alert(session, category=AttackCategory.DOS, roots=["c" * 64], start=NOW - timedelta(minutes=5, seconds=-10))
        make_alert(session, roots=["d" * 64], src="203.0.113.71")  # other entity: ignored
        make_alert(session, roots=["e" * 64], start=NOW - timedelta(hours=3))  # other window: ignored
        session.commit()
    result = evaluate(api, single.id)
    assert result["factors"]["agent_consensus"] == 0.5 and "conflicting_evidence" in result["flags"]


def test_case_7_stale_intel(make_api: Callable[..., Api]) -> None:
    api = make_api(virustotal_api_key=SecretStr("vt"), otx_api_key=SecretStr("otx"))
    api.client.app.state.intel_transport = intel_transport(vt=lambda ip: httpx.Response(429),
                                                           otx=lambda ip: httpx.Response(429))[0]
    now = datetime.now(timezone.utc)  # taken at run time: event age must stay small next to the 30 h intel age
    events = [{"event_type": "conn", "timestamp": (now - timedelta(minutes=2) + timedelta(seconds=i)).isoformat(),
               "source_ip": "45.33.32.156", "source_port": 40000 + i, "destination_ip": "10.0.0.9",
               "destination_port": 1000 + i, "protocol": "tcp"} for i in range(25)]
    run(api, data_mode="uploaded", job_ids=[submit_events(api, events)])
    alert = alerts_by(api, category="port_scan")[0]
    fetched = now - timedelta(hours=30)
    with api.session_factory() as session:  # an expired cached result from an earlier live lookup
        for source, data in (("virustotal", {"found": True, "malicious": 20, "suspicious": 0, "harmless": 60,
                                             "undetected": 10}),
                             ("otx", {"found": True, "pulses": 3, "tags": []})):
            session.add(ThreatIntelligence(indicator="45.33.32.156", indicator_type="ip", source=source,
                                           mode=IntelMode.LIVE, intelligence_data=data, stale=False,
                                           fetched_at=fetched, expires_at=fetched + timedelta(hours=24)))
        session.commit()
    findings = assess(api, alert["id"]).json()["payload"]["findings"]
    assert {(f["mode"], f["stale"]) for f in findings} == {("cached", True)}
    result = evaluate(api, alert["id"], now + timedelta(minutes=1))
    assert result["factors"]["source_reputation"] == 0.85 and "stale_intel" in result["flags"]  # (0.95 + 0.75) / 2
    freshness = result["factor_basis"]["information_freshness"]["basis"]
    assert freshness["used"] == "intel" and freshness["intel_age_seconds"] >= 30 * 3600


def test_case_8_unknown_source_and_no_original_time(make_api: Callable[..., Api]) -> None:
    api = make_api()
    events = [{"event_type": "auth_failure", "timestamp": (NOW - timedelta(minutes=2, seconds=-i)).isoformat(),
               "source_ip": "198.51.100.90", "destination_ip": "10.0.0.22", "destination_port": 22,
               "protocol": "tcp"} for i in range(12)]
    run(api, data_mode="uploaded", job_ids=[submit_events(api, events)])
    result = evaluate(api, alerts_by(api, category="brute_force")[0]["id"])
    assert result["factors"]["source_reliability"] is None and "unknown_source" in result["flags"]
    assert "rule_engine/json is not in the configuration" in result["missing"]["source_reliability"]
    with api.session_factory() as session:
        timeless = make_alert(session, roots=["f" * 64], src="203.0.113.99")
        timeless.evidence = {**timeless.evidence, "window_start": None, "window_end": None}
        session.commit()
    result = evaluate(api, timeless.id)
    assert result["factors"]["information_freshness"] is None
    assert "no original event time" in result["missing"]["information_freshness"]


def test_case_9_manipulated_feedback_and_reproducibility(make_api: Callable[..., Api]) -> None:
    api = make_api()
    as_of = NOW
    with api.session_factory() as session:
        target = make_alert(session, roots=["1" * 64], src="203.0.113.80")
        others = [make_alert(session, roots=[f"{i:064x}"], src=f"198.51.100.{i}") for i in range(12)]
        user = session.scalars(select(User).where(User.username == "ana")).one()
        session.commit()
        target_id = target.id

        def feedback(alert: Alert, **kw: Any) -> None:
            values = dict(alert_id=alert.id, user_id=user.id, feedback_type=FeedbackType.TRUE_POSITIVE, verified=True,
                          detector_id=alert.detector_id, rule_version=alert.rule_version,
                          created_at=as_of - timedelta(hours=1))
            values.update(kw)
            session.add(AnalystFeedback(**values))

        for alert in others[:9]:
            feedback(alert)  # 9 verified outcomes: still below 10
        session.commit()
    baseline = evaluate(api, target_id, as_of)
    assert baseline["factors"]["historical_detector_precision"] is None

    with api.session_factory() as session:
        others = [session.get(Alert, a.id) for a in others]
        user = session.scalars(select(User).where(User.username == "ana")).one()
        feedback(others[9], verified=False)                                   # unverified comment
        feedback(others[10], voided=True, voided_by=user.id, voided_at=as_of - timedelta(minutes=30))
        feedback(others[11], created_at=as_of + timedelta(minutes=5))        # recorded after the evaluation
        feedback(others[9], feedback_type=FeedbackType.COMMENT)              # comments never count
        session.commit()
    again = evaluate(api, target_id, as_of)
    for key in ("trust_score", "coverage", "factors", "flags", "explanation", "input_hash"):
        assert again[key] == baseline[key], key  # unchanged, and reproducible

    with api.session_factory() as session:
        feedback(session.get(Alert, others[9].id), feedback_type=FeedbackType.FALSE_POSITIVE)
        session.commit()
    counted = evaluate(api, target_id, as_of)["factors"]["historical_detector_precision"]
    assert counted == round((1 + 9) / (2 + 10), 6)  # 9 TP + 1 FP, Beta(1+TP, 1+FP) mean


def test_weight_set_versions_are_immutable(make_api: Callable[..., Api], tmp_path: Path) -> None:
    api = make_api()
    config = load_trust_config()
    with api.session_factory() as session:
        first = sync_weight_set(session, config)
        session.commit()
        assert first.is_active and first.version == config.version
        changed = config.model_copy(update={"weights": {**config.weights, "agent_consensus": 0.10,
                                                         "evidence_quality": 0.15}})
        with pytest.raises(TrustConfigError, match="already exists with different weights"):
            sync_weight_set(session, changed)
        session.rollback()
        newer = sync_weight_set(session, changed.model_copy(update={"version": "2026.12-2"}))
        session.commit()
        active = session.scalars(select(TrustWeightSet).where(TrustWeightSet.is_active.is_(True))).all()
        assert [w.version for w in active] == ["2026.12-2"] and newer.is_active


def test_trust_api(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    alert = alerts_by(api, category="sql_injection")[0]
    assess(api, alert["id"])
    message = api.client.post(f"{API}/trust/evaluate/{alert['id']}", headers=api.h("ana")).json()
    assert message["status"] == "succeeded" and message["sender_agent"] == "trust_evaluation"
    assert api.client.post(f"{API}/trust/evaluate/{alert['id']}", headers=api.h("vic")).status_code == 403
    listed = api.client.get(f"{API}/trust/evaluations", params={"alert_id": alert["id"]}, headers=api.h("vic")).json()
    assert len(listed) == 1 and listed[0]["explanation"] is None and listed[0]["confidence_status"] == "not_quantified"
    evaluation_id = listed[0]["id"]
    full = api.client.get(f"{API}/trust/evaluations/{evaluation_id}", headers=api.h("ana")).json()
    masked = api.client.get(f"{API}/trust/evaluations/{evaluation_id}", headers=api.h("vic")).json()
    assert full["explanation"].startswith("Trust score") and full["weight_set_version"] == "2026.12-1"
    assert "10.0.0.30" not in str(masked)  # viewers never see the internal target
    weights = api.client.get(f"{API}/trust/weights", headers=api.h("vic")).json()
    assert weights["weights"]["detection_confidence"] == 0.2 and weights["active_in_database"] == "2026.12-1"
    assert api.client.get(f"{API}/trust/sources", headers=api.h("vic")).json() == []
    assert api.client.get(f"{API}/trust/evaluations/999999", headers=api.h("vic")).status_code == 404
    assert "trust.evaluate" in api.audit()
    with api.session_factory() as session:
        stored = session.get(TrustEvaluation, evaluation_id)
        assert stored.weight_set_id and stored.input_hash == full["input_hash"]
