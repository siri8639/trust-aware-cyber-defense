"""Phase 3.5: the pure trust engine against the design's test cases 1-3 and 10-14, plus randomised checks.

Cases 4-9 need stored alerts, feedback and intel: see tests/test_trust_agent.py.
"""

from __future__ import annotations

import multiprocessing
import random
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.trust.config import TRUST_FILE, TrustConfigError, load_trust_config
from app.trust.engine import FACTORS, FactorValue, TrustInputs, WeightSet, evaluate

DEFAULT = {"source_reliability": 0.15, "detection_confidence": 0.20, "historical_detector_precision": 0.15,
           "source_reputation": 0.15, "agent_consensus": 0.15, "evidence_quality": 0.10, "information_freshness": 0.10}


def weights(**overrides: float) -> WeightSet:
    return WeightSet(version="test", weights={**DEFAULT, **overrides})


def inputs(flags: list[str] | None = None, **values: float | None) -> TrustInputs:
    factors = {}
    for name in FACTORS:
        value = values.get(name, 0.9)
        factors[name] = FactorValue(value=value) if value is not None else FactorValue(missing_reason=f"no {name}")
    return TrustInputs(factors=factors, input_flags=flags or [])


# --- Case 1, 2, 3 and the worked example ----------------------------------------------------


def test_case_1_all_factors() -> None:
    values = dict(zip(FACTORS, (0.8, 0.85, 0.6, 0.9, 0.7, 0.9, 0.95), strict=True))
    result = evaluate(inputs(**values), weights())
    exact = 100 * sum(DEFAULT[f] * values[f] for f in FACTORS)
    assert result.trust_score == round(exact, 2) and result.coverage == 1.0 and result.missing == {}
    assert result.confidence_status == "not_quantified"


def test_case_2_and_design_worked_example() -> None:
    result = evaluate(inputs(source_reliability=0.80, detection_confidence=0.85, historical_detector_precision=None,
                             source_reputation=0.90, agent_consensus=None, evidence_quality=0.90,
                             information_freshness=0.95), weights())
    assert result.coverage == 0.7 and result.trust_score == 87.14  # design: 0.61 / 0.70 x 100 = 87.1
    assert set(result.missing) == {"historical_detector_precision", "agent_consensus"}
    assert all(result.missing.values())  # each with its reason
    assert "Historical detector precision (weight 0.15): no data - no historical_detector_precision." \
        in result.explanation


def test_case_3_only_always_present_factors() -> None:
    result = evaluate(inputs(**{f: None for f in FACTORS if f not in ("detection_confidence", "evidence_quality")}),
                      weights())
    assert result.coverage == 0.3 and result.trust_score == 90.0  # design Alert A: 90 on thin evidence
    assert "insufficient_evidence" in result.flags
    with pytest.raises(ValidationError, match="always present"):
        inputs(detection_confidence=None)


# --- Cases 10-13 ---------------------------------------------------------------------------


@pytest.mark.parametrize(("overrides", "message"), [
    ({"agent_consensus": -0.1, "evidence_quality": 0.35}, "negative"),
    ({"agent_consensus": "0.15"}, "not a number"),
    ({"agent_consensus": float("nan")}, "not a number"),
    ({"agent_consensus": True}, "not a number"),
    ({"agent_consensus": 0.10}, "sum to 0.950000"),           # case 11: never rescaled
    ({"agent_consensus": 0.15 + 2e-6}, "not 1"),
])
def test_cases_10_and_11_invalid_weight_sets(overrides: dict, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        weights(**overrides)
    with pytest.raises(ValidationError, match="exactly the seven factors"):
        WeightSet(version="x", weights={**DEFAULT, "extra": 0.0})


def test_case_10_backend_refuses_to_start_with_invalid_weights(tmp_path: Path, make_settings) -> None:  # noqa: ANN001
    from app.main import create_app
    bad = tmp_path / "trust.yaml"
    bad.write_text(TRUST_FILE.read_text(encoding="utf-8").replace("agent_consensus: 0.15", "agent_consensus: -0.15"),
                   encoding="utf-8")
    with pytest.raises(TrustConfigError, match="negative"):
        load_trust_config(bad)
    with pytest.raises(SystemExit, match="Trust settings: invalid trust.yaml.*negative"):
        create_app(make_settings(trust_config_file=bad))
    create_app(make_settings())  # the shipped file is valid


def test_case_12_score_boundaries() -> None:
    zero = evaluate(inputs(**{f: 0.0 for f in FACTORS}), weights())
    one = evaluate(inputs(**{f: 1.0 for f in FACTORS}), weights())
    assert (zero.trust_score, one.trust_score) == (0.0, 100.0)
    assert (zero.band, one.band) == ("very_low", "high")


def test_case_13_coverage_boundary() -> None:
    rest = {"source_reliability": 0.11, "historical_detector_precision": 0.1, "source_reputation": 0.1,
            "agent_consensus": 0.1, "information_freshness": 0.0}
    only_two = {f: None for f in FACTORS if f not in ("detection_confidence", "evidence_quality")}
    below = evaluate(inputs(**only_two), weights(**rest, detection_confidence=0.30, evidence_quality=0.29))
    rest["source_reliability"] = 0.10
    at = evaluate(inputs(**only_two), weights(**rest, detection_confidence=0.31, evidence_quality=0.29))
    assert below.coverage == 0.59 and "insufficient_evidence" in below.flags
    assert at.coverage == 0.6 and "insufficient_evidence" not in at.flags


# --- Case 14: reproducibility in a separate process ----------------------------------------


def evaluate_in_child(payload: dict) -> dict:
    return evaluate(TrustInputs(**payload["inputs"]), WeightSet(**payload["weights"])).model_dump()


def test_case_14_same_inputs_same_result_in_another_process() -> None:
    case = inputs(flags=["stale_intel"], agent_consensus=None, source_reputation=0.73, information_freshness=0.1234)
    payload = {"inputs": case.model_dump(), "weights": weights().model_dump()}
    with ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn")) as pool:
        child = pool.submit(evaluate_in_child, payload).result(timeout=120)
    assert child == evaluate(case, weights()).model_dump()


# --- Flags, bands and randomised property checks ------------------------------------------


def test_flags_and_bands() -> None:
    result = evaluate(inputs(detection_confidence=0.45, source_reliability=0.3, flags=["stale_intel", "stale_intel"]),
                      weights())
    assert result.flags == ["low_detection_confidence", "stale_intel", "unreliable_source"]
    assert [evaluate(inputs(**{f: v for f in FACTORS}), weights()).band for v in (0.75, 0.74, 0.5, 0.25, 0.24)] == \
        ["high", "medium", "medium", "low", "very_low"]


def test_randomised_scores_stay_in_range_and_coverage_is_the_available_weight() -> None:
    rng = random.Random(20261206)
    for _ in range(500):
        raw = [rng.random() for _ in FACTORS]
        total = sum(raw)
        values = [r / total for r in raw[:-1]]
        values.append(1.0 - sum(values))
        weight_set = WeightSet(version="r", weights=dict(zip(FACTORS, values, strict=True)))
        present = {f: rng.random() if rng.random() < 0.7 else None for f in FACTORS}
        present["detection_confidence"] = rng.random()
        present["evidence_quality"] = rng.random()
        result = evaluate(inputs(**present), weight_set)
        expected_coverage = sum(weight_set.weights[f] for f in FACTORS if present[f] is not None)
        assert 0.0 <= result.trust_score <= 100.0
        assert abs(result.coverage - expected_coverage) < 1e-6


def test_shipped_trust_file() -> None:
    config = load_trust_config()
    assert config.weight_set().weights == DEFAULT
    assert config.source_reliability["rule_engine/zeek"] == 0.80
    assert config.historical_precision.min_verified_outcomes == 10
