"""Phase 3.3.2: windowed rules, SQL-injection signature and Suricata import, per attack type.

Sample files come from app.collection.samples; other inputs are built inline.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from itertools import count
from pathlib import Path
from typing import Any

import pytest

from app.collection import samples
from app.collection.parsing import parse_file
from app.detection.config import load_detection_config
from app.detection.evidence import evidence_root_id
from app.detection.rules_engine import (EventRecord, RuleContext, detect_brute_force, detect_ddos, detect_dos,
                                        detect_port_scan, detect_sql_injection, import_suricata_alerts)
from app.detection.scoring import parse_networks
from app.models.enums import AttackCategory, DetectionMethod, Severity, SourceType
from app.schemas.events import NormalizedEvent

T0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
_ids = count(1)


@pytest.fixture(scope="module")
def ctx() -> RuleContext:
    return RuleContext(config=load_detection_config())


def to_record(event: NormalizedEvent) -> EventRecord:
    return EventRecord(id=next(_ids), event_type=event.event_type, source_name=event.source_name,
                       timestamp=event.timestamp, source_ip=event.source_ip, source_port=event.source_port,
                       destination_ip=event.destination_ip, destination_port=event.destination_port,
                       protocol=event.protocol, metadata=event.metadata,
                       root=evidence_root_id(event_type=event.event_type, event_hash=event.event_hash(),
                                             timestamp=event.timestamp, source_ip=event.source_ip,
                                             source_port=event.source_port, destination_ip=event.destination_ip,
                                             destination_port=event.destination_port, protocol=event.protocol,
                                             metadata=event.metadata))


@pytest.fixture(scope="module")
def sample_records(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[EventRecord]]:
    folder = tmp_path_factory.mktemp("samples")
    samples.write_all(folder)
    out = {}
    for name, source_type in [("sample_traffic.pcap", SourceType.PCAP), ("conn.log", SourceType.ZEEK),
                              ("ssh.json", SourceType.ZEEK), ("eve.json", SourceType.SURICATA),
                              ("events.json", SourceType.JSON)]:
        out[name] = [to_record(r) for r in parse_file(source_type, folder / name, name)
                     if isinstance(r, NormalizedEvent)]
    return out


def rec(seconds: float | None, src: str = "203.0.113.9", dst: str = "10.0.0.50", dport: int | None = 80,
        sport: int | None = None, event_type: str = "pcap.flow", source_name: str = "pcap",
        meta: dict[str, Any] | None = None) -> EventRecord:
    n = next(_ids)
    ts = None if seconds is None else T0 + timedelta(seconds=seconds)
    sport = sport if sport is not None else 10000 + n % 50000
    root = evidence_root_id(event_type=event_type, event_hash=f"{n:064x}", timestamp=ts, source_ip=src,
                            source_port=sport, destination_ip=dst, destination_port=dport, protocol="tcp",
                            metadata=meta or {})
    return EventRecord(id=n, event_type=event_type, source_name=source_name, timestamp=ts, source_ip=src,
                       source_port=sport, destination_ip=dst, destination_port=dport, protocol="tcp",
                       metadata=meta or {}, root=root)


# --- Port scan ---------------------------------------------------------------------------


@pytest.mark.parametrize("sample", ["sample_traffic.pcap", "conn.log"])
def test_port_scan_on_samples(ctx: RuleContext, sample_records: dict, sample: str) -> None:
    alerts = detect_port_scan(sample_records[sample], ctx)
    assert len(alerts) == 1
    alert = alerts[0]
    assert (alert.category, alert.method, alert.rule_id, alert.rule_version) == (
        AttackCategory.PORT_SCAN, DetectionMethod.RULE, "port_scan", "1")
    assert (alert.entity.source_ip, alert.entity.destination_ip) == ("203.0.113.7", "10.0.0.20")
    assert alert.measurement["x"] == 30 and alert.confidence_basis["r"] == 1.5
    assert alert.detection_confidence == 0.6464 and alert.severity is Severity.LOW
    assert alert.evidence_root_count == 30 and alert.event_count == 30
    assert alert.measurement["ports"] == list(range(20, 50))


def test_pcap_and_zeek_scan_alerts_share_their_evidence_roots(ctx: RuleContext, sample_records: dict) -> None:
    pcap = detect_port_scan(sample_records["sample_traffic.pcap"], ctx)[0]
    zeek = detect_port_scan(sample_records["conn.log"], ctx)[0]
    assert pcap.detection_source == "pcap" and zeek.detection_source == "zeek"
    assert pcap.evidence_root_ids == zeek.evidence_root_ids  # one observation, counted once by trust
    assert pcap.fingerprint() != zeek.fingerprint()


def test_port_scan_threshold_window_and_untimed_events(ctx: RuleContext) -> None:
    below = [rec(i * 0.1, dport=1000 + i) for i in range(19)]
    assert detect_port_scan(below, ctx) == []
    exactly = below + [rec(2.0, dport=2000)]
    alert = detect_port_scan(exactly, ctx)[0]
    assert alert.measurement["x"] == 20 and alert.detection_confidence == 0.5  # at the threshold: no lean
    slow = [rec(i * 4.0, dport=3000 + i) for i in range(40)]  # 40 ports over 156 s: at most 16 in any 60 s
    assert detect_port_scan(slow, ctx) == []
    untimed = [rec(None, dport=4000 + i) for i in range(60)]
    assert detect_port_scan(untimed, ctx) == []  # never placed in a window by guessing a time


def test_critical_asset_raises_severity(sample_records: dict) -> None:
    ctx = RuleContext(config=load_detection_config(), critical_assets=parse_networks("10.0.0.20/32"))
    alert = detect_port_scan(sample_records["sample_traffic.pcap"], ctx)[0]
    assert alert.severity is Severity.MEDIUM
    assert alert.severity_basis["escalations"] == ["target is on the critical-asset list"]
    assert alert.detection_confidence == 0.6464  # severity never changes detection confidence


# --- Brute force -------------------------------------------------------------------------


def test_ssh_brute_force_from_zeek_with_later_success(ctx: RuleContext, sample_records: dict) -> None:
    alerts = detect_brute_force(sample_records["ssh.json"], ctx)
    assert len(alerts) == 1
    alert = alerts[0]
    # 11 failed sessions x 3 attempts + 2 failures before the final success = 35 failed logins.
    assert alert.measurement["failed_logins"] == 35 and alert.confidence_basis["r"] == 3.5
    assert alert.detection_confidence == 0.9116
    assert alert.entity.service == "ssh" and alert.entity.destination_port == 22
    assert alert.measurement["successful_logins_after"] == 1
    assert alert.severity is Severity.HIGH and alert.severity_basis["base"] == "medium"


def test_brute_force_needs_login_outcomes(ctx: RuleContext, sample_records: dict) -> None:
    assert detect_brute_force(sample_records["events.json"], ctx) == []  # 5 failures < 10
    assert detect_brute_force(sample_records["sample_traffic.pcap"], ctx) == []  # flows carry no outcome
    assert detect_brute_force(sample_records["conn.log"], ctx) == []


def test_web_and_ftp_and_json_failures(ctx: RuleContext) -> None:
    web = [rec(i, event_type="zeek.http", source_name="zeek", meta={"uri": "/wp-login.php", "status_code": 401})
           for i in range(12)]
    web += [rec(i, event_type="zeek.http", source_name="zeek", meta={"uri": "/index.html", "status_code": 401})
            for i in range(30)]  # 401 outside a login path: not a login failure
    alert = detect_brute_force(web, ctx)[0]
    assert alert.entity.service == "http" and alert.measurement["failed_logins"] == 12

    ftp = [rec(i, dport=21, event_type="zeek.ftp", source_name="zeek", meta={"command": "PASS", "reply_code": 530})
           for i in range(10)] + [rec(20, dport=21, event_type="zeek.ftp", source_name="zeek",
                                      meta={"command": "PASS", "reply_code": 230})]
    alert = detect_brute_force(ftp, ctx)[0]
    assert alert.entity.service == "ftp" and alert.severity is Severity.HIGH

    spread = [rec(i * 40.0, dport=22, event_type="auth_failure", source_name="json", meta={"service": "ssh"})
              for i in range(12)]  # 12 failures over 440 s: at most 8 in any 5 minutes
    assert detect_brute_force(spread, ctx) == []


def test_untimed_success_does_not_escalate(ctx: RuleContext) -> None:
    failures = [rec(i, dport=22, event_type="auth_failure", source_name="json", meta={"service": "ssh"})
                for i in range(10)]
    untimed = rec(None, dport=22, event_type="auth_success", source_name="json", meta={"service": "ssh"})
    alert = detect_brute_force(failures + [untimed], ctx)[0]
    assert alert.severity is Severity.MEDIUM and alert.measurement["successful_logins_after"] == 0


# --- DoS and DDoS ------------------------------------------------------------------------


def test_dos(ctx: RuleContext) -> None:
    flood = [rec(i * 0.008, src="198.51.100.66", sport=20000 + i) for i in range(600)]  # 600 in 4.8 s
    alert = detect_dos(flood, ctx)[0]
    assert alert.category is AttackCategory.DOS and alert.measurement["x"] == 600
    assert alert.confidence_basis["r"] == 1.2 and alert.severity is Severity.MEDIUM
    assert alert.entity.destination_port == 80 and alert.evidence_root_count == 600
    assert len(alert.event_ids) == 600
    assert detect_dos(flood[:499], ctx) == []
    slow = [rec(i * 0.1, src="198.51.100.67", sport=20000 + i) for i in range(600)]  # 60 s: ~100 per 10 s
    assert detect_dos(slow, ctx) == []


def test_dos_counts_each_observation_once(ctx: RuleContext) -> None:
    flood = [rec(i * 0.008, src="198.51.100.66", sport=20000 + i) for i in range(300)]
    # The same 300 connections reported again by a second record type of the same sensor.
    copies = [rec_copy(r) for r in flood]
    assert detect_dos(flood + copies, ctx) == []  # 300 roots, not 600 events


def rec_copy(r: EventRecord) -> EventRecord:
    return EventRecord(id=r.id + 10_000_000, event_type="suricata.flow", source_name=r.source_name,
                       timestamp=r.timestamp, source_ip=r.source_ip, source_port=r.source_port,
                       destination_ip=r.destination_ip, destination_port=r.destination_port, protocol=r.protocol,
                       metadata={}, root=r.root)


def test_ddos(ctx: RuleContext) -> None:
    attack = [rec(j * 0.3 + i * 0.001, src=f"198.51.{100 + i // 250}.{i % 250 + 1}", sport=30000 + j)
              for i in range(60) for j in range(25)]  # 60 sources x 25 connections in 7.3 s
    alerts = detect_ddos(attack, ctx)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.measurement["x"] == 60 and alert.severity is Severity.HIGH
    assert alert.entity.source_ip is None and alert.entity.destination_ip == "10.0.0.50"
    assert alert.detection_confidence == rule_dc(60, 50)
    light = [rec(j * 0.3 + i * 0.001, src=f"198.51.100.{i + 1}", sport=30000 + j)
             for i in range(60) for j in range(10)]  # every source below the per-source rate
    assert detect_ddos(light, ctx) == []


def rule_dc(x: float, threshold: float) -> float:
    from app.detection.scoring import rule_confidence
    return rule_confidence(x, threshold, load_detection_config().confidence)[0]


# --- SQL injection signature -------------------------------------------------------------


@pytest.mark.parametrize("uri", [
    "/items?id=1%20UNION%20SELECT%20username,password%20FROM%20users",
    "/items?id=1+union+all+select+1,2",
    "/login?user=admin'%20OR%20'1'='1",
    "/q?x=1;%20DROP%20TABLE%20users",
    "/q?x=1%2527%2520OR%25201%253D1",  # double-encoded ' OR 1=1
    "/p?id=1%20AND%20SLEEP(5)",
    "/p?id=1'--",
])
def test_sql_injection_signature_matches(ctx: RuleContext, uri: str) -> None:
    alerts = detect_sql_injection([rec(1, event_type="zeek.http", source_name="zeek", meta={"uri": uri})], ctx)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.category is AttackCategory.SQL_INJECTION and alert.detection_confidence == 0.6
    assert alert.confidence_basis["method"] == "signature_prior" and alert.severity is Severity.HIGH


@pytest.mark.parametrize("uri", ["/index.html", "/search?q=select+a+union+rep", "/blog/union-station-or-1",
                                 "/a?b=c--d", "/products?category=information"])
def test_sql_injection_signature_ignores_ordinary_uris(ctx: RuleContext, uri: str) -> None:
    assert detect_sql_injection([rec(1, event_type="zeek.http", source_name="zeek", meta={"uri": uri})], ctx) == []


def test_sql_injection_groups_requests_and_handles_missing_times(ctx: RuleContext) -> None:
    hits = [rec(i, event_type="suricata.http", source_name="suricata",
                meta={"url": f"/items?id={i}%20UNION%20SELECT%201"}) for i in range(3)]
    hits.append(rec(None, event_type="suricata.http", source_name="suricata", meta={"url": "/x?id=1'--"}))
    alert = detect_sql_injection(hits, ctx)[0]
    assert alert.measurement["matching_requests"] == 4 and alert.window_start == T0
    assert alert.window_end == T0 + timedelta(seconds=2)


# --- Suricata import --------------------------------------------------------------------


def test_suricata_sample_alerts_are_imported(ctx: RuleContext, sample_records: dict) -> None:
    result = import_suricata_alerts(sample_records["eve.json"], ctx)
    assert result.unmapped_priority == 0
    by_rule = {a.rule_id: a for a in result.alerts}
    assert set(by_rule) == {"sid:2010937", "sid:2006445"}
    scan, sqli = by_rule["sid:2010937"], by_rule["sid:2006445"]
    assert (scan.category, scan.detection_confidence, scan.rule_version, scan.method) == (
        AttackCategory.PORT_SCAN, 0.7, "3", DetectionMethod.IDS)  # "mySQL" in a scan signature is not SQLi
    assert scan.measurement["suricata_alerts"] == 3 and scan.entity.destination_port is None
    assert scan.confidence_basis["provisional"] is True and scan.detector_id == "suricata"
    assert (sqli.category, sqli.detection_confidence, sqli.severity) == (
        AttackCategory.SQL_INJECTION, 0.9, Severity.HIGH)
    assert sqli.entity.destination_port == 80


def test_suricata_unknown_priority_is_not_guessed(ctx: RuleContext) -> None:
    odd = rec(1, event_type="suricata.alert", source_name="suricata",
              meta={"signature_id": 1, "rev": 1, "signature": "LOCAL test", "category": "Misc", "severity": 4})
    result = import_suricata_alerts([odd], ctx)
    assert result.alerts == [] and result.unmapped_priority == 1
    other = rec(2, event_type="suricata.alert", source_name="suricata",
                meta={"signature_id": 2, "rev": 1, "signature": "LOCAL policy", "category": "Misc", "severity": 3})
    assert import_suricata_alerts([other], ctx).alerts[0].category is AttackCategory.OTHER


def test_benign_sample_traffic_raises_nothing_else(ctx: RuleContext, sample_records: dict) -> None:
    everything = [r for records in sample_records.values() for r in records]
    assert detect_dos(everything, ctx) == [] and detect_ddos(everything, ctx) == []
    assert detect_sql_injection(everything, ctx) == []  # the SQLi sample is only inside a Suricata alert
