"""Phase 3.3.1: rule file, detection-confidence formula, severity table, evidence roots, alert contract."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.detection.config import DetectionConfigError, load_detection_config
from app.detection.evidence import evidence_root_id
from app.detection.scoring import (parse_networks, rule_confidence, severity_for, signature_confidence,
                                   suricata_confidence)
from app.models.enums import AttackCategory, DetectionMethod, Severity
from app.schemas.alerts import AlertCandidate, AlertEntity

T0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def config():  # noqa: ANN201
    return load_detection_config()


# --- Rule file -----------------------------------------------------------------------


def test_shipped_rule_file_matches_the_design(config) -> None:  # noqa: ANN001
    rules = config.rules
    assert (rules.port_scan.window_seconds, rules.port_scan.threshold) == (60, 20)
    assert (rules.brute_force.window_seconds, rules.brute_force.threshold) == (300, 10)
    assert (rules.dos.window_seconds, rules.dos.threshold) == (10, 500)
    assert (rules.ddos.window_seconds, rules.ddos.threshold) == (10, 50)
    assert (config.confidence.c0, config.confidence.h, config.confidence.provisional) == (0.5, 1.0, True)
    assert config.signatures["sql_injection_uri"].prior == 0.6
    assert config.suricata.priority_confidence == {1: 0.9, 2: 0.7, 3: 0.5}
    base = {k.value: v.value for k, v in config.severity.base.items()}
    assert base == {"port_scan": "low", "brute_force": "medium", "dos": "medium", "ddos": "high",
                    "sql_injection": "high", "malware": "high", "other": "medium"}
    assert len(config.file_sha256) == 64


@pytest.mark.parametrize(("change", "message"), [
    (("threshold: 20", "threshold: 0"), "greater than 0"),
    (("c0: 0.5", "c0: 1.5"), "less than 1"),
    (("    port_scan: low\n", ""), "no base severity for: port_scan"),
    (("prior: 0.6", "prior: 2"), "less than 1"),
    (('- "information_schema"', '- "information_schema("'), "does not compile"),
    (("version: \"2026.12-1\"", "version: \"2026.12-1\"\nextra_key: 1"), "Extra inputs"),
])
def test_invalid_rule_files_are_refused_with_a_reason(tmp_path: Path, change: tuple[str, str], message: str) -> None:
    from app.detection.config import DEFAULT_RULES_FILE
    text = DEFAULT_RULES_FILE.read_text(encoding="utf-8")
    assert change[0] in text
    path = tmp_path / "rules.yaml"
    path.write_text(text.replace(change[0], change[1], 1), encoding="utf-8")
    with pytest.raises(DetectionConfigError) as error:
        load_detection_config(path)
    assert message in str(error.value)


def test_yaml_objects_are_never_constructed(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("!!python/object/apply:os.system ['echo hacked']\n", encoding="utf-8")
    with pytest.raises(DetectionConfigError, match="not valid YAML"):
        load_detection_config(path)
    with pytest.raises(DetectionConfigError, match="cannot read"):
        load_detection_config(tmp_path / "missing.yaml")


# --- Detection confidence --------------------------------------------------------------


@pytest.mark.parametrize(("x", "expected"), [(20, 0.5), (40, 0.75), (60, 0.875), (30, 0.6464), (35, 0.7027)])
def test_confidence_formula_matches_the_design_examples(config, x: float, expected: float) -> None:  # noqa: ANN001
    value, basis = rule_confidence(x, 20, config.confidence)
    assert value == expected
    assert basis["r"] == round(x / 20, 4) and basis["provisional"] is True


def test_confidence_is_monotonic_and_clamped(config) -> None:  # noqa: ANN001
    values = [rule_confidence(x, 10, config.confidence)[0] for x in range(10, 2000, 7)]
    assert values == sorted(values) and values[0] == 0.5 and max(values) == 0.99
    with pytest.raises(ValueError):
        rule_confidence(9, 10, config.confidence)  # below threshold: no alert
    with pytest.raises(ValueError):
        rule_confidence(5, 0, config.confidence)


def test_signature_and_suricata_confidence(config) -> None:  # noqa: ANN001
    assert signature_confidence(0.6)[0] == 0.6 and signature_confidence(0.6)[1]["provisional"] is True
    assert [suricata_confidence(p, config)[0] for p in (1, 2, 3)] == [0.9, 0.7, 0.5]  # type: ignore[index]
    assert suricata_confidence(4, config) is None and suricata_confidence(None, config) is None  # never guessed


# --- Severity -------------------------------------------------------------------------


def test_severity_base_escalations_and_independence(config) -> None:  # noqa: ANN001
    assets = parse_networks("10.0.0.20, 10.0.1.0/24")
    sev, basis = severity_for(AttackCategory.PORT_SCAN, config, target_ip="10.0.0.9", critical_assets=assets)
    assert sev is Severity.LOW and basis["escalations"] == [] and basis["provisional"] is True
    assert severity_for(AttackCategory.PORT_SCAN, config, target_ip="10.0.0.20", critical_assets=assets)[0] \
        is Severity.MEDIUM
    sev, basis = severity_for(AttackCategory.BRUTE_FORCE, config, target_ip="10.0.1.7", critical_assets=assets,
                              success_after_brute_force=True)
    assert sev is Severity.CRITICAL and len(basis["escalations"]) == 2
    # Capped at critical; the success escalation applies only to brute force.
    assert severity_for(AttackCategory.DDOS, config, target_ip="10.0.1.7", critical_assets=assets,
                        success_after_brute_force=True)[0] is Severity.CRITICAL
    assert severity_for(AttackCategory.DOS, config, target_ip=None, critical_assets=[],
                        success_after_brute_force=True)[0] is Severity.MEDIUM


# --- Evidence roots -------------------------------------------------------------------


def root(**overrides: object) -> str:
    values = dict(event_type="pcap.flow", event_hash="h" * 64, timestamp=T0, source_ip="203.0.113.7",
                  source_port=40000, destination_ip="10.0.0.20", destination_port=22, protocol="tcp", metadata={})
    values.update(overrides)
    return evidence_root_id(**values)  # type: ignore[arg-type]


def test_same_connection_from_pcap_and_zeek_is_one_root() -> None:
    assert root() == root(event_type="zeek.conn", event_hash="z" * 64,
                          timestamp=T0 + timedelta(microseconds=400_000))
    assert root(event_type="zeek.ssh", protocol=None) == root()  # Zeek ssh rides on TCP
    assert root(destination_port=23) != root() and root(timestamp=T0 + timedelta(seconds=1)) != root()


def test_suricata_alert_and_incomplete_events() -> None:
    alert = root(event_type="suricata.alert", metadata={"flow_id": 7, "signature_id": 2010937})
    assert alert != root() and alert == root(event_type="suricata.alert", event_hash="x" * 64,
                                              metadata={"flow_id": 7, "signature_id": 2010937})
    assert root(timestamp=None) == "h" * 64 and root(source_port=None) == "h" * 64  # falls back to content hash


# --- Alert contract -------------------------------------------------------------------


def candidate(**overrides: object) -> AlertCandidate:
    values: dict[str, object] = dict(
        category=AttackCategory.PORT_SCAN, detection_confidence=0.6464, confidence_basis={"provisional": True},
        severity=Severity.LOW, severity_basis={"provisional": True}, method=DetectionMethod.RULE,
        detection_source="pcap", detector_id="rule_engine", detector_version="2026.12-1", rule_id="port_scan",
        rule_version="1", entity=AlertEntity(source_ip="203.0.113.7", destination_ip="10.0.0.20"),
        window_start=T0, window_end=T0 + timedelta(seconds=2), event_ids=[3, 1, 2, 3], event_count=4,
        evidence_root_ids=["b" * 64, "a" * 64, "a" * 64], evidence_root_count=2)
    values.update(overrides)
    return AlertCandidate(**values)  # type: ignore[arg-type]


def test_alert_contract_validation_and_fingerprint() -> None:
    alert = candidate()
    assert alert.event_ids == [1, 2, 3] and alert.evidence_root_ids == ["a" * 64, "b" * 64]
    assert alert.fingerprint() == candidate(event_ids=[9]).fingerprint()  # same finding, other references
    assert alert.fingerprint() != candidate(rule_version="2").fingerprint()
    for bad in ({"detection_confidence": 1.2}, {"confidence_basis": {}}, {"event_ids": []},
                {"window_end": T0 - timedelta(seconds=1)}, {"evidence_root_ids": []}):
        with pytest.raises(ValidationError):
            candidate(**bad)
