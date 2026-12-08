"""Phase 3.3.4: ML pipeline mechanics on SYNTHETIC CICFlowMeter-format data (see tests/ml_synthetic.py).

Nothing here measures real detection accuracy: the classes are generated to be separable.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sqlalchemy import select

from app.ml.features import features_from_event, map_label, resolve_columns
from app.ml.registry import ModelLoadError, load_model, register
from app.ml.training import TrainingError, TrainingOptions, split_by_time_blocks, train
from app.models import Alert, ModelVersion
from ml_synthetic import write_csv
from test_detection_agent import ingest, run
from test_monitoring_api import API, Api, make_api, sample_dir  # noqa: F401 - fixtures used by name


@pytest.mark.parametrize(("label", "expected"), [
    ("BENIGN", "benign"), ("DDoS", "ddos"), ("DoS Hulk", "dos"), ("DoS GoldenEye", "dos"), ("DoS slowloris", "dos"),
    ("DoS Slowhttptest", "dos"), ("PortScan", "port_scan"), ("FTP-Patator", "brute_force"),
    ("SSH-Patator", "brute_force"), ("Web Attack \x96 Brute Force", "brute_force"),
    ("Web Attack - Sql Injection", "sql_injection"), ("Bot", "malware"), ("Web Attack \x96 XSS", "other"),
    ("Infiltration", "other"), ("Heartbleed", "other"), ("DoS Hulk - Attempted", None), ("Weird", None), ("", None)])
def test_label_mapping_follows_the_design_table(label: str, expected: str | None) -> None:
    assert map_label(label) == expected


def test_column_resolution_and_missing_columns() -> None:
    found = resolve_columns([" Destination Port", " Protocol", " Timestamp", " Flow Duration", " Total Fwd Packets",
                             " Total Backward Packets", "Total Length of Fwd Packets", " Total Length of Bwd Packets",
                             "FIN Flag Count", " SYN Flag Count", " RST Flag Count", " ACK Flag Count", " Label"])
    assert found["packets_bwd"] == " Total Backward Packets"
    with pytest.raises(ValueError, match="protocol, timestamp"):
        resolve_columns(["Destination Port", "Flow Duration", "Label"])


def test_event_features_never_guess() -> None:
    meta = {"duration": 0.21, "packets_fwd": 4, "packets_rev": 3, "payload_bytes_fwd": 300, "payload_bytes_rev": 1200,
            "tcp_flags_fwd": "AFPS", "tcp_flags_rev": "AFPS"}
    row = features_from_event("pcap.flow", "tcp", 443, meta, True)
    assert row is not None and row["flag_syn"] == 1.0 and row["flag_rst"] == 0.0
    assert row["payload_per_packet_fwd"] == 75.0 and row["destination_port"] == 443.0
    assert features_from_event("pcap.flow", "tcp", 443, {k: v for k, v in meta.items() if k != "payload_bytes_fwd"},
                               True) is None  # flows from before payload bytes were recorded
    zeek = {"duration": 0.21, "orig_pkts": 5, "resp_pkts": 3, "orig_bytes": 300, "resp_bytes": 1200}
    assert features_from_event("zeek.conn", "tcp", 443, zeek, True) is None  # no history: no flags, not scored
    assert features_from_event("zeek.conn", "tcp", 443, {**zeek, "history": "ShADadFf"}, True)["flag_fin"] == 1.0
    assert features_from_event("zeek.conn", "udp", 53, zeek, False) is not None
    assert features_from_event("suricata.flow", "tcp", 1, meta, False) is None


def test_time_block_split_keeps_blocks_whole() -> None:
    rng = np.random.default_rng(3)
    stamps = pd.to_datetime("2017-07-05 08:00") + pd.to_timedelta(rng.uniform(0, 8 * 3600, 5000), unit="s")
    table = pd.DataFrame({"timestamp": stamps, "label": rng.choice(["benign", "dos"], 5000)})
    split = split_by_time_blocks(table, seed=1)
    blocks = table["timestamp"].dt.floor("5min")
    assert (pd.crosstab(blocks, split) > 0).sum(axis=1).max() == 1  # no block in two splits
    shares = split.value_counts(normalize=True)
    assert abs(shares["train"] - 0.6) < 0.08 and abs(shares["validation"] - 0.2) < 0.08


def test_training_cleaning_report_and_sigmoid_calibration(tmp_path: Path) -> None:
    csv = write_csv(tmp_path / "flows.csv", 400, extras=True)
    result = train([csv], tmp_path / "models", TrainingOptions(version="t1", seed=5))
    report = result.report
    assert report["rows_read"] == 1604
    assert (report["dropped_attempted"], report["dropped_unknown_label"], report["dropped_missing_or_infinite"]) == (1, 1, 1)
    assert report["duplicates_removed"] >= 1
    assert set(report["split_sizes"]) == {"benign", "port_scan", "dos", "brute_force"}
    calibration = result.metrics["calibration"]
    assert calibration["method"] == "sigmoid"  # fewer than 1,000 validation flows per class
    assert 0 <= calibration["ece"] <= 1 and 0 <= calibration["brier"] <= 2 and calibration["reliability_bins"]
    assert set(result.metrics["per_class"]) == {"benign", "port_scan", "dos", "brute_force"}
    assert result.metrics["benign_false_positive_rate"] is not None
    assert result.artifact_path.name == f"{result.artifact_sha256}.joblib" and result.artifact_path.exists()
    assert list(result.dataset_hashes) == ["flows.csv"] and result.training_settings["class_weight"] == "balanced"
    assert "destination_port" in result.training_settings["features"]


def test_isotonic_with_enough_validation_flows_and_original_column_names(tmp_path: Path) -> None:
    csv = write_csv(tmp_path / "orig.csv", 6000, original_columns=True, hours=24)
    result = train([csv], tmp_path / "models", TrainingOptions(version="t2", include_destination_port=False))
    assert min(result.metrics["calibration"]["validation_counts"].values()) >= 1000
    assert result.metrics["calibration"]["method"] == "isotonic"
    assert "destination_port" not in result.training_settings["features"]


def test_training_refuses_unusable_input(tmp_path: Path) -> None:
    bad = tmp_path / "bad.csv"
    bad.write_text("Destination Port,Flow Duration,Label\n80,10,BENIGN\n", encoding="utf-8")
    with pytest.raises(TrainingError, match="lacks required columns"):
        train([bad], tmp_path / "m", TrainingOptions())
    with pytest.raises(TrainingError, match="file not found"):
        train([tmp_path / "missing.csv"], tmp_path / "m", TrainingOptions())
    empty = tmp_path / "empty.csv"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(TrainingError, match="empty.csv: No columns to parse"):
        train([empty], tmp_path / "m", TrainingOptions())
    tiny = write_csv(tmp_path / "tiny.csv", 3, hours=1)  # too few blocks for every class in every split
    with pytest.raises(TrainingError, match="no flows in the validation or test split"):
        train([tiny], tmp_path / "m", TrainingOptions())


def test_registry_refuses_tampered_or_missing_artifacts(make_api: Callable[..., Api], tmp_path: Path) -> None:
    api = make_api()
    model_dir = tmp_path / "models"
    result = train([write_csv(tmp_path / "f.csv", 300)], model_dir, TrainingOptions(version="t3"))
    with api.session_factory() as session:
        record = register(session, result, "synthetic", "t3")
        session.commit()
        loaded = load_model(session, model_dir, record.id)
        assert loaded.classes == sorted(loaded.classes) and loaded.sha256 == result.artifact_sha256
        with pytest.raises(ModelLoadError, match="does not match any registered model"):
            load_model(session, model_dir, record.id + 100)
        record.training_settings = {**record.training_settings, "sklearn_version": "0.0.1"}
        record.artifact_sha256 = "0" * 64
        session.commit()
        with pytest.raises(ModelLoadError, match="missing from MODEL_DIR"):
            load_model(session, model_dir, record.id)
        tampered = model_dir / f"{'0' * 64}.joblib"
        tampered.write_bytes(result.artifact_path.read_bytes() + b"x")
        with pytest.raises(ModelLoadError, match="does not match its recorded SHA-256"):
            load_model(session, model_dir, record.id)
        record.artifact_sha256 = result.artifact_sha256
        session.commit()
        with pytest.raises(ModelLoadError, match="trained with scikit-learn 0.0.1"):
            load_model(session, model_dir, record.id)


def test_ml_detector_in_the_agent(make_api: Callable[..., Api], sample_dir: Path, tmp_path: Path) -> None:
    api = make_api()
    model_dir = tmp_path / "models"
    result = train([write_csv(tmp_path / "f.csv", 800, hours=12)], model_dir, TrainingOptions(version="t4"))
    with api.session_factory() as session:
        model_id = register(session, result, "synthetic", "t4").id
        session.commit()
    jobs = ingest(api, sample_dir)

    with_model = make_api(api.engine, ml_model_id=model_id, model_dir=model_dir)
    payload = run(with_model, data_mode="demo", job_ids=jobs).json()["payload"]
    ml = next(d for d in payload["detectors"] if d["detector"] == "ml_classifier")
    assert ml["status"] == "ok" and "not scored because a feature was unavailable" in ml["note"]  # Zeek: no history
    assert payload["complete"] is True  # every detector ran
    with with_model.session_factory() as session:
        ml_alerts = session.scalars(select(Alert).where(Alert.detector_id == "ml_classifier")).all()
        assert ml_alerts and all(a.model_version_id == model_id and a.detection_method.value == "ml" for a in ml_alerts)
        assert all(a.confidence_basis["method"] == "calibrated_probability" for a in ml_alerts)
        # The synthetic model also flags the sample's payload-less SSH sessions: an artefact of synthetic
        # training data, which is why these tests check mechanics and not accuracy.
        scan = [a for a in ml_alerts if a.attack_type.value == "port_scan"
                and a.evidence["entity"]["source_ip"] == "203.0.113.7"]
        assert len(scan) == 1
        assert scan[0].evidence["event_count"] >= 25 and scan[0].detector_version == "synthetic:t4"
        assert scan[0].evidence["flags"] == ([] if result.metrics["calibration"]["calibrated"]
                                             else ["uncalibrated", "low_detection_confidence"])

    broken = make_api(api.engine, ml_model_id=model_id, model_dir=tmp_path / "empty")
    payload = run(broken, data_mode="demo", job_ids=jobs).json()["payload"]
    ml = next(d for d in payload["detectors"] if d["detector"] == "ml_classifier")
    assert ml["status"] == "failed" and "missing from MODEL_DIR" in ml["error"] and payload["complete"] is False
