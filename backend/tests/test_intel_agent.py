"""Phase 3.4.3-4: ATT&CK mapping, the Threat Analysis agent and /intel, over alerts from the real pipeline.

External HTTP is replaced by httpx.MockTransport (design: "Mocked HTTP tests"); everything else is real.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.intel import providers as providers_module
from app.intel import service as intel_service
from app.models import Alert
from test_detection_agent import ingest, run
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name

KEYS = {"virustotal_api_key": SecretStr("vt-key"), "otx_api_key": SecretStr("otx-key")}
PUBLIC_C2 = "45.33.32.156"
T0 = datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def no_retry_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(providers_module, "RETRY_PAUSE_SECONDS", 0)
    # The rate limiters are process-wide by design; each test starts with fresh ones.
    monkeypatch.setattr(intel_service, "_limiters", {})


def intel_transport(vt: Callable[[str], httpx.Response] | None = None,
                    otx: Callable[[str], httpx.Response] | None = None,
                    nvd: Callable[[str], httpx.Response] | None = None) -> tuple[httpx.MockTransport, list[str]]:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        indicator = request.url.path.rstrip("/").split("/")[-1]
        if request.url.host == "www.virustotal.com" and vt:
            return vt(indicator)
        if request.url.host == "otx.alienvault.com" and otx:
            return otx(request.url.path.split("/")[-2])
        if request.url.host == "services.nvd.nist.gov" and nvd:
            return nvd(request.url.params["cveId"])
        return httpx.Response(500)

    return httpx.MockTransport(handler), seen


def vt_json(malicious: int) -> httpx.Response:
    return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": 0, "harmless": 60, "undetected": 10}}}})


def otx_json(pulses: int, tags: list[str]) -> httpx.Response:
    return httpx.Response(200, json={"pulse_info": {"count": pulses, "pulses": [{"tags": tags}]}})


def assess(api: Api, alert_id: int, who: str = "ana") -> Any:
    return api.client.post(f"{API}/intel/assess/{alert_id}", headers=api.h(who))


def alerts_by(api: Api, **filters: Any) -> list[dict[str, Any]]:
    return api.client.get(f"{API}/detection/alerts", params={"limit": 100, **filters}, headers=api.h("ana")).json()["items"]


def submit_events(api: Api, events: list[dict[str, Any]], mode: str = "uploaded") -> int:
    response = api.client.post(f"{API}/events", params={"data_mode": mode}, content=json.dumps(events),
                               headers=api.h("ana", **{"Content-Type": "application/json"}))
    assert response.status_code == 200, response.text
    return response.json()["job"]["id"]


def outbound_scan(src: str = "10.0.0.9", dst: str = PUBLIC_C2) -> list[dict[str, Any]]:
    return [{"event_type": "conn", "timestamp": (T0 + timedelta(seconds=i)).isoformat(), "source_ip": src,
             "source_port": 40000 + i, "destination_ip": dst, "destination_port": 1000 + i, "protocol": "tcp"}
            for i in range(25)]


# --- Demo samples with mock providers ----------------------------------------------------


def test_demo_alerts_are_assessed_with_mock_intel(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="demo", job_ids=ingest(api, sample_dir))
    scan = next(a for a in alerts_by(api, category="port_scan", detector_id="rule_engine"))
    message = assess(api, scan["id"]).json()
    assert message["status"] == "succeeded" and message["sender_agent"] == "threat_analysis"
    result = message["payload"]
    assert [(i["value"], i["role"], i["internal"], i["looked_up"]) for i in result["indicators"]] == [
        ("203.0.113.7", "source", False, True), ("10.0.0.20", "destination", True, False)]
    by_provider = {f["provider"]: f for f in result["findings"]}
    assert set(by_provider) == {"mock_virustotal", "mock_otx"}
    assert (by_provider["mock_virustotal"]["verdict"], by_provider["mock_virustotal"]["reputation"]) == ("malicious", 0.85)
    assert (by_provider["mock_otx"]["verdict"], by_provider["mock_otx"]["reputation"]) == ("malicious", 0.75)
    assert all(f["mode"] == "mock" and f["counts_for_trust"] for f in result["findings"])  # demo data
    assert result["reputation"] == 0.8 and result["reputation_basis"]["provisional"] is True
    assert [t["id"] for t in result["techniques"]] == ["T1595.001"]  # scan from outside: reconnaissance
    assert "outside the network" in result["techniques"][0]["basis"]
    assert result["severity_adjustment"] is None and result["conflicts"] == []
    assert "10.0.0.20: internal address, not looked up" in result["missing"]

    brute = alerts_by(api, category="brute_force")[0]
    techniques = [t["id"] for t in assess(api, brute["id"]).json()["payload"]["techniques"]]
    assert techniques == ["T1110", "T1110.001"]
    sqli = next(a for a in alerts_by(api, category="sql_injection"))
    payload = assess(api, sqli["id"]).json()["payload"]
    assert payload["reputation"] == 0.55 and [t["id"] for t in payload["techniques"]] == ["T1190"]
    assert any("mock_otx for 203.0.113.50: provider has no data" == m for m in payload["missing"])

    stored = api.client.get(f"{API}/intel/assessments/{scan['id']}", headers=api.h("ana")).json()
    assert stored["payload"]["reputation"] == 0.8
    assert api.client.get(f"{API}/intel/assessments/{scan['id']}", headers=api.h("vic")).status_code == 403
    assert assess(api, scan["id"], "vic").status_code == 403
    assert assess(api, 999999).status_code == 404
    assert "intel.assess" in api.audit()


def test_mock_intel_never_counts_outside_demo_mode(make_api: Callable[..., Api], sample_dir: Path) -> None:
    api = make_api()
    run(api, data_mode="uploaded", job_ids=ingest(api, sample_dir, mode="uploaded"))
    scan = alerts_by(api, category="port_scan", detector_id="rule_engine")[0]
    result = assess(api, scan["id"]).json()["payload"]
    assert {f["mode"] for f in result["findings"]} == {"mock"}
    assert not any(f["counts_for_trust"] for f in result["findings"]) and result["reputation"] is None
    assert "source reputation: no intel that counts for trust" in result["missing"]
    assert any("mock data, not used outside demo mode" in m for m in result["missing"])


# --- Live providers over mocked HTTP ------------------------------------------------------


def test_live_intel_and_malware_escalation(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)
    transport, seen = intel_transport(vt=lambda ip: vt_json(20), otx=lambda ip: otx_json(12, ["Botnet", "C2"]))
    api.client.app.state.intel_transport = transport
    job = submit_events(api, outbound_scan())
    run(api, data_mode="uploaded", job_ids=[job])
    alert = alerts_by(api, category="port_scan")[0]
    assert alert["severity"] == "low"

    result = assess(api, alert["id"]).json()["payload"]
    assert {(f["provider"], f["mode"], f["verdict"]) for f in result["findings"]} == {
        ("virustotal", "live", "malicious"), ("otx", "live", "malicious")}
    assert result["reputation"] == round((0.95 + 0.90) / 2, 4)
    assert [t["id"] for t in result["techniques"]] == ["T1046"]  # internal source: discovery
    adjustment = result["severity_adjustment"]
    assert (adjustment["from_severity"], adjustment["to_severity"]) == ("low", "medium")
    assert "malware infrastructure" in adjustment["reason"]
    assert all("10.0.0.9" not in url for url in seen)  # the internal host never left the network
    with api.session_factory() as session:
        stored = session.get(Alert, alert["id"])
        assert stored.severity.value == "medium" and stored.severity_basis["intel_escalation"]["to"] == "medium"

    again = assess(api, alert["id"]).json()["payload"]
    assert again["severity_adjustment"] is None  # applied once only
    assert {f["mode"] for f in again["findings"]} == {"cached"} and len(seen) == 2  # served from the cache


def test_inbound_attack_from_malware_host_does_not_escalate(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)
    api.client.app.state.intel_transport = intel_transport(
        vt=lambda ip: vt_json(20), otx=lambda ip: otx_json(12, ["botnet"]))[0]
    run(api, data_mode="uploaded", job_ids=[submit_events(api, outbound_scan(src=PUBLIC_C2, dst="10.0.0.9"))])
    alert = alerts_by(api, category="port_scan")[0]
    result = assess(api, alert["id"]).json()["payload"]
    assert result["severity_adjustment"] is None and [t["id"] for t in result["techniques"]] == ["T1595.001"]


def test_provider_failures_are_reported_never_filled(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)
    api.client.app.state.intel_transport = intel_transport(
        vt=lambda ip: httpx.Response(429), otx=lambda ip: httpx.Response(401))[0]
    run(api, data_mode="uploaded", job_ids=[submit_events(api, outbound_scan())])
    alert = alerts_by(api, category="port_scan")[0]
    message = assess(api, alert["id"]).json()
    result = message["payload"]
    assert message["status"] == "succeeded"
    assert {(f["provider"], f["status"], f["reason"]) for f in result["findings"]} == {
        ("virustotal", "unavailable", "rate_limited_by_provider"), ("otx", "unavailable", "bad_api_key")}
    assert result["reputation"] is None and all(f["reputation"] is None for f in result["findings"])
    assert result["severity_adjustment"] is None


def test_clean_verdict_and_disagreement_are_conflicts(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)
    api.client.app.state.intel_transport = intel_transport(
        vt=lambda ip: vt_json(0), otx=lambda ip: otx_json(5, ["scanner"]))[0]
    run(api, data_mode="uploaded", job_ids=[submit_events(api, outbound_scan(src="8.8.4.4", dst="10.0.0.9"))])
    alert = alerts_by(api, category="port_scan")[0]
    conflicts = assess(api, alert["id"]).json()["payload"]["conflicts"]
    assert conflicts == ["providers disagree about 8.8.4.4: otx=malicious, virustotal=clean"]


def test_cve_from_suricata_signature_is_looked_up(make_api: Callable[..., Api], tmp_path: Path) -> None:
    api = make_api()
    nvd_body = {"totalResults": 1, "vulnerabilities": [{"cve": {
        "id": "CVE-2021-44228", "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features ..."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]}}}]}
    transport, seen = intel_transport(nvd=lambda cve: httpx.Response(200, json=nvd_body))
    api.client.app.state.intel_transport = transport
    eve = json.dumps({"timestamp": "2026-11-30T10:00:00.000000+0000", "flow_id": 9, "event_type": "alert",
                      "src_ip": "203.0.113.50", "src_port": 41000, "dest_ip": "10.0.0.30", "dest_port": 8080,
                      "proto": "TCP", "alert": {"signature_id": 2034647, "rev": 2, "severity": 1,
                                                "signature": "ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)",
                                                "category": "Attempted Administrator Privilege Gain"}}) + "\n"
    response = api.upload("ana", eve.encode(), "suricata", "eve.json", data_mode="demo")
    api.wait(response.json()["job"]["id"])
    run(api, data_mode="demo", job_ids=[response.json()["job"]["id"]])
    alert = alerts_by(api, detector_id="suricata")[0]
    result = assess(api, alert["id"]).json()["payload"]
    assert [c["id"] for c in result["cves"]] == ["CVE-2021-44228"]
    cve = result["cves"][0]["finding"]
    assert (cve["provider"], cve["mode"], cve["details"]["cvss_score"]) == ("nvd", "live", 10.0)
    assert sum("services.nvd.nist.gov" in url for url in seen) == 1


# --- Direct /intel routes ------------------------------------------------------------------


def test_investigate_cve_and_mitre_routes(make_api: Callable[..., Api]) -> None:
    api = make_api(**KEYS)
    transport, seen = intel_transport(vt=lambda ip: vt_json(1), otx=lambda ip: otx_json(0, []),
                                      nvd=lambda cve: httpx.Response(200, json={"totalResults": 0}))
    api.client.app.state.intel_transport = transport
    post = lambda body, who="ana": api.client.post(f"{API}/intel/investigate", json=body, headers=api.h(who))  # noqa: E731

    refused = post({"indicator": "10.1.2.3"})
    assert (refused.status_code, refused.json()["error"]["code"]) == (422, "indicator_refused") and not seen
    assert post({"indicator": "not-an-ip"}).status_code == 422
    live = post({"indicator": "8.8.8.8"}).json()
    assert {(f["provider"], f["verdict"]) for f in live["findings"]} == {("virustotal", "suspicious"),
                                                                        ("otx", "no_data")}
    documentation = post({"indicator": "203.0.113.99"}).json()
    assert {f["status"] for f in documentation["findings"]} == {"not_queried"}  # not publicly routable
    assert post({"indicator": "8.8.8.8"}, "vic").status_code == 403

    assert api.client.get(f"{API}/intel/cve/cve-2099-0001", headers=api.h("ana")).json()["verdict"] == "no_data"
    assert api.client.get(f"{API}/intel/cve/CVE-21", headers=api.h("ana")).status_code == 422
    scans = api.client.get(f"{API}/intel/mitre/port_scan", params={"source": "internal"}, headers=api.h("ana")).json()
    assert [t["id"] for t in scans] == ["T1046"]
    assert api.client.get(f"{API}/intel/mitre/nonsense", headers=api.h("ana")).status_code == 422
    assert api.audit().count("intel.investigate") == 2  # refused requests never reach a provider

    offline = make_api(api.engine, intel_live_enabled=False)
    result = offline.client.get(f"{API}/intel/cve/CVE-2021-44228", headers=offline.h("ana")).json()
    assert (result["status"], result["reason"]) == ("unavailable", "live lookups are turned off")
