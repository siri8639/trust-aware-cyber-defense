"""Phase 6 evaluation scripts: the calibration search, the baseline, the reference table and an end-to-end run
on SYNTHETIC flows (a check that the scripts work, not a result)."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from app.trust.config import load_trust_config
from app.trust.engine import FACTORS, FactorValue, TrustInputs, evaluate
from evaluation import experiment
from evaluation.experiment import (baseline_action, calibrate_weights, load_reference, main, rates, weight_grid)


def test_weight_grid_is_every_composition_in_steps_of_005() -> None:
    grid = weight_grid(0.05)
    assert grid.shape == (230230, 7)  # C(26, 6): non-negative multiples of 0.05 over 7 factors summing to 1
    assert np.allclose(grid.sum(axis=1), 1) and grid.min() >= 0
    assert len({tuple(row) for row in np.round(grid * 20).astype(int)}) == len(grid)


def _inputs(confidence: float, reliability: float) -> TrustInputs:
    factors = {f: FactorValue(missing_reason="not used") for f in FACTORS}
    factors["detection_confidence"] = FactorValue(value=confidence)
    factors["evidence_quality"] = FactorValue(value=0.5)
    factors["source_reliability"] = FactorValue(value=reliability)
    return TrustInputs(factors=factors)


def test_calibration_matches_the_runtime_formula_and_finds_the_informative_factor() -> None:
    rng = np.random.default_rng(0)
    attack = rng.random(400) < 0.5
    rows = [_inputs(0.9 if a else 0.1, float(rng.random())) for a in attack]  # confidence separates, reliability is noise
    defaults = load_trust_config().weight_set()
    found = calibrate_weights(rows, attack, defaults, "test")
    weights = found["weight_set"].weights
    # Of the factors present, all weight goes to the one that carries the label. Weights on factors that are
    # null for every alert change no score, so they are set by the tie rule (closest to the defaults).
    assert weights["detection_confidence"] > 0 and weights["source_reliability"] == weights["evidence_quality"] == 0
    assert found["tied_sets"] > 1
    # The search's Brier equals the engine's own scores under the chosen weights (missing factors dropped).
    scores = np.array([evaluate(r, found["weight_set"]).trust_score for r in rows]) / 100
    assert found["brier"] == pytest.approx(float(np.mean((scores - attack) ** 2)), abs=1e-6)
    assert found["brier"] <= found["default_brier"]


def test_baseline_follows_the_design() -> None:
    assert baseline_action("critical", True) == baseline_action("high", True) == "recommend_block"
    assert baseline_action("high", False) == "escalate"
    assert baseline_action("medium", True) == "warn" and baseline_action("low", True) == "log"


def test_reference_table_is_frozen_and_complete() -> None:
    reference = load_reference()
    assert reference["version"] and len(reference["sha256"]) == 64
    assert set(reference["attack"]) == {"low", "medium", "high", "critical"}
    assert "warn" not in reference["benign"] and "escalate" not in reference["benign"]


def test_rates_count_what_the_design_names() -> None:
    attack = np.array([False, False, True, True])
    severity = np.array(["low", "low", "high", "high"], dtype=object)
    rank = np.array([2, 0, 0, 3])  # benign warned, benign deprioritized, true high deprioritized, true high escalated
    out = rates(attack, severity, rank, np.array([False, True, False, True]))
    assert out == {"decision_accuracy": 0.5, "false_escalation_rate": 0.5, "missed_escalation_rate": 0.5,
                   "true_alerts_deprioritized": 0.5, "workload_share": 0.5}


def test_synthetic_check_runs_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(experiment, "BOOTSTRAP", 50)
    main(["synthetic-check", "--out", str(tmp_path), "--seeds", "1", "--rows", "6000", "--max-iter", "50"])
    report = (tmp_path / "results.md").read_text()
    assert report.startswith("> **SYNTHETIC DATA") and "not results" in report
    import json
    result = json.loads((tmp_path / "results.json").read_text())
    assert result["provenance"]["synthetic"] is True and result["summary"]["determinism_mismatches"] == 0
    assert {"baseline", "proposed", "calibrated_weights", "sensitivity_intel_30pct_wrong"} <= set(result["summary"]["systems"])
    assert result["seeds"][0]["historical_precision"]["seeded"] is True


def test_unpinned_or_changed_dataset_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "flows.csv"
    data.write_text("x\n")
    assert experiment.check_manifest("synthetic", [data])["pinned"] is False
    manifest = tmp_path / "datasets.yaml"
    manifest.write_text("synthetic:\n  files: {flows.csv: '0000'}\n")
    monkeypatch.setattr(experiment, "HERE", tmp_path)
    with pytest.raises(SystemExit, match="differ from the pinned"):
        experiment.check_manifest("synthetic", [data])
