"""Phase 6 experiment: conventional baseline vs the trust-aware system on the same detections.

Design sections implemented here: "Systems compared", "Metrics", "Trust weight calibration", "Reporting rules".

    python -m evaluation.experiment run --dataset cicids2017_distrinet --data <csv files...> --out results/
    python -m evaluation.experiment hash <csv files...>          # lines for evaluation/datasets.yaml
    python -m evaluation.experiment synthetic-check --out results/synthetic   # pipeline check, NOT a result

What runs is the production code: the same loader and 5-minute block split as training (prepare_table), the
same model trainer, the trust engine's evaluate() and the policy's decide(). Only the factor inputs are built
offline, as the design prescribes for this experiment:

- one alert per flow the model labels as an attack (detector ml_classifier, sensor class ml_classifier/pcap)
- source reputation: null in the main experiment (testbed addresses would leak labels); simulated with set error
  rates only in the clearly labelled sensitivity study
- historical detector precision: seeded from validation-split labels with the runtime formula and minimum, and
  labelled "seeded"
- agent consensus: one detector gives one evidence root, so the factor is null, exactly as at runtime
- evidence quality: the runtime sub-weights; completeness and observations are 1 for a complete flow record;
  raw retained is an option (default 1: the PCAP is kept)
- information freshness: the run replays each flow at its own time, so event age is 0 and the value is 1
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import platform
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
import yaml
from sklearn.metrics import roc_auc_score

from app.decision.policy import DecisionInput, decide, load_policy
from app.detection.config import load_detection_config
from app.detection.scoring import severity_for
from app.ml.features import feature_names
from app.ml.training import (TrainingOptions, calibration_metrics, classification_metrics, prepare_table,
                             sha256_file, train)
from app.models.enums import AttackCategory
from app.trust.config import TrustConfig, load_trust_config
from app.trust.engine import FACTORS, FactorValue, TrustInputs, WeightSet, evaluate

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent
SENSOR_CLASS = "ml_classifier/pcap"
BOOTSTRAP = 1000
DEFAULT_SEEDS = (42, 43, 44, 45, 46)
LEVELS = {"deprioritize_pending_review": "deprioritized", "log": "deprioritized", "investigate": "investigate",
          "warn": "warn", "escalate": "escalate", "recommend_block": "response", "recommend_isolation": "response"}
RANK = {"deprioritized": 0, "investigate": 1, "warn": 2, "escalate": 3, "response": 4}


# --- Provenance -----------------------------------------------------------------------------------


def code_sha256() -> str:
    """Hash of the backend code and settings this run used (stands in for a commit id when there is no git)."""
    digest = hashlib.sha256()
    for path in sorted([*BACKEND.glob("app/**/*.py"), *BACKEND.glob("app/**/*.yaml"), *HERE.glob("*.py"),
                        *HERE.glob("*.yaml")]):
        digest.update(str(path.relative_to(BACKEND)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def check_manifest(dataset: str, files: list[Path]) -> dict[str, Any]:
    manifest = yaml.safe_load((HERE / "datasets.yaml").read_text())
    if dataset not in manifest:
        raise SystemExit(f"dataset {dataset!r} is not in evaluation/datasets.yaml ({', '.join(manifest)})")
    pinned = manifest[dataset].get("files") or {}
    hashes = {f.name: sha256_file(f) for f in files}
    wrong = [f"{name}: expected {pinned[name]}, got {digest}" for name, digest in hashes.items()
             if name in pinned and pinned[name] != digest]
    if wrong:
        raise SystemExit("files differ from the pinned versions in datasets.yaml:\n  " + "\n  ".join(wrong))
    unpinned = sorted(set(hashes) - set(pinned))
    return {"dataset": dataset, "file_sha256": hashes, "pinned": not unpinned, "unpinned_files": unpinned}


# --- Alerts and factors ---------------------------------------------------------------------------


@dataclass
class Alerts:
    """The alerts of one split: one per flow the model labels as an attack."""

    true_label: np.ndarray        # dataset class, e.g. "benign", "port_scan"
    predicted: np.ndarray         # model class
    confidence: np.ndarray        # calibrated probability of the predicted class
    raw_confidence: np.ndarray    # the uncalibrated model's probability of the same class
    severity: np.ndarray

    @property
    def is_attack(self) -> np.ndarray:
        return self.true_label != "benign"

    def __len__(self) -> int:
        return len(self.true_label)


def category_of(label: str) -> AttackCategory:
    return AttackCategory(label) if label in AttackCategory._value2member_map_ else AttackCategory.OTHER


def make_alerts(model: Any, table: pd.DataFrame, features: list[str]) -> Alerts:
    calibrated = model["pipeline"]
    classes = np.array(model["classes"])
    probabilities = calibrated.predict_proba(table[features])
    raw = calibrated.estimator.predict_proba(table[features])  # the frozen, uncalibrated model
    raw_classes = list(calibrated.estimator.classes_)
    predicted_index = probabilities.argmax(axis=1)
    predicted = classes[predicted_index]
    keep = predicted != "benign"
    raw_index = np.array([raw_classes.index(c) for c in predicted])
    detection = load_detection_config()
    severity = {label: severity_for(category_of(label), detection, target_ip=None, critical_assets=[])[0].value
                for label in set(predicted[keep])}
    return Alerts(true_label=table["label"].to_numpy()[keep], predicted=predicted[keep],
                  confidence=probabilities.max(axis=1)[keep],
                  raw_confidence=raw[np.arange(len(raw)), raw_index][keep],
                  severity=np.array([severity[p] for p in predicted[keep]], dtype=object))


def seeded_precision(validation: Alerts, config: TrustConfig) -> dict[str, Any]:
    """Runtime formula (1 + TP) / (2 + TP + FP) and minimum, with validation labels standing in for feedback."""
    tp, fp = int(validation.is_attack.sum()), int((~validation.is_attack).sum())
    value = round((1 + tp) / (2 + tp + fp), 6) if tp + fp >= config.historical_precision.min_verified_outcomes else None
    return {"value": value, "true_positives": tp, "false_positives": fp, "seeded": True,
            "note": "seeded from validation-split labels, standing in for verified analyst feedback"}


@dataclass(frozen=True)
class Variant:
    name: str
    weights: WeightSet
    raw_confidence: bool = False
    consensus: bool = True
    intel_error_rate: float | None = None   # sensitivity study only


def factor_rows(alerts: Alerts, variant: Variant, config: TrustConfig, precision: dict[str, Any],
                raw_retained: float, seed: int) -> list[TrustInputs]:
    reliability = config.source_reliability.get(SENSOR_CLASS)
    q = config.evidence_quality
    quality = round(min(1.0, q.completeness * 1.0 + q.observations * 1.0 + q.raw_retained * raw_retained), 6)
    rng = np.random.default_rng(seed)
    wrong = (rng.random(len(alerts)) < variant.intel_error_rate) if variant.intel_error_rate is not None else None
    rows = []
    confidence = alerts.raw_confidence if variant.raw_confidence else alerts.confidence
    for i in range(len(alerts)):
        flags: list[str] = []
        reputation = FactorValue(missing_reason="no intel in the offline experiment (testbed addresses leak labels)")
        consensus = FactorValue(missing_reason="only one independent evidence root assessed this entity")
        if wrong is not None:
            says_malicious = bool(alerts.is_attack[i]) != bool(wrong[i])
            if says_malicious:  # the band a malicious VirusTotal ratio gets
                reputation = FactorValue(value=0.95, basis={"simulated": True, "verdict": "malicious"})
            else:  # a clean verdict: low reputation and, at runtime, one contradicting group
                reputation = FactorValue(value=0.15, basis={"simulated": True, "verdict": "clean"})
                if variant.consensus:
                    consensus = FactorValue(value=0.5, basis={"agreeing_groups": 1, "contradicting_groups": 1,
                                                              "simulated": True})
                flags.append("conflicting_evidence")
        if not variant.consensus:
            consensus = FactorValue(missing_reason="ablation: consensus not used")
        rows.append(TrustInputs(factors={
            "source_reliability": FactorValue(value=reliability, basis={"sensor_class": SENSOR_CLASS})
            if reliability is not None else FactorValue(missing_reason=f"{SENSOR_CLASS} not configured"),
            "detection_confidence": FactorValue(value=float(round(confidence[i], 6)),
                                                basis={"calibrated": not variant.raw_confidence}),
            "historical_detector_precision": FactorValue(value=precision["value"], basis={"seeded": True})
            if precision["value"] is not None else FactorValue(missing_reason="too few seeded outcomes"),
            "source_reputation": reputation,
            "agent_consensus": consensus,
            "evidence_quality": FactorValue(value=quality, basis={"offline": True}),
            "information_freshness": FactorValue(value=1.0, basis={"event_age_seconds": 0, "replayed": True}),
        }, input_flags=flags))
    return rows


# --- Decisions -----------------------------------------------------------------------------------


def baseline_action(severity: str, source_external: bool) -> str:
    """Design: critical/high escalate (block recommended for an external source), medium warn, low log."""
    if severity in ("critical", "high"):
        return "recommend_block" if source_external else "escalate"
    return "warn" if severity == "medium" else "log"


def run_variant(alerts: Alerts, variant: Variant, config: TrustConfig, policy: Any, precision: dict[str, Any],
                args: argparse.Namespace, seed: int) -> dict[str, Any]:
    thresholds = config.limits()
    scores, coverage, actions, rules, hashes = [], [], [], [], []
    for i, inputs in enumerate(factor_rows(alerts, variant, config, precision, args.raw_retained, seed)):
        result = evaluate(inputs, variant.weights, thresholds)
        decision = decide(policy, DecisionInput(
            pipeline_complete=True, severity=alerts.severity[i], trust_score=result.trust_score,
            coverage=result.coverage, flags=tuple(result.flags), category=category_of(str(alerts.predicted[i])),
            internal_host_involved=args.internal_target, source_external=args.external_source))
        scores.append(result.trust_score)
        coverage.append(result.coverage)
        actions.append(decision.action.value)
        rules.append(decision.rule_id)
        hashes.append(result.input_hash)
    return {"scores": np.array(scores), "coverage": np.array(coverage), "actions": np.array(actions, dtype=object),
            "rules": np.array(rules, dtype=object), "input_hashes": hashes}


def tally(values: np.ndarray) -> dict[str, int]:
    return {str(k): int(v) for k, v in pd.Series(values).value_counts().sort_index().items()}


# --- Metrics -------------------------------------------------------------------------------------


def load_reference() -> dict[str, Any]:
    path = HERE / "reference_decisions.yaml"
    return {**yaml.safe_load(path.read_text()), "sha256": sha256_file(path)}


def decision_measures(alerts: Alerts, actions: np.ndarray, reference: dict[str, Any]) -> dict[str, np.ndarray]:
    levels = np.array([LEVELS[a] for a in actions], dtype=object)
    rank = np.array([RANK[level] for level in levels])
    acceptable = np.array([level in (reference["attack"][sev] if attack else reference["benign"])
                           for level, sev, attack in zip(levels, alerts.severity, alerts.is_attack)])
    return {"rank": rank, "acceptable": acceptable, "levels": levels}


def rates(attack: np.ndarray, severity: np.ndarray, rank: np.ndarray, acceptable: np.ndarray) -> dict[str, float]:
    def share(mask: np.ndarray, condition: np.ndarray) -> float:
        return float(condition[mask].mean()) if mask.any() else float("nan")

    high = attack & np.isin(severity, ["high", "critical"])
    return {"decision_accuracy": float(acceptable.mean()) if len(acceptable) else float("nan"),
            "false_escalation_rate": share(~attack, rank >= RANK["warn"]),        # = false alerts reaching Warn+
            "missed_escalation_rate": share(high, rank == RANK["deprioritized"]),
            "true_alerts_deprioritized": share(attack, rank == RANK["deprioritized"]),
            "workload_share": float((rank >= RANK["investigate"]).mean()) if len(rank) else float("nan")}


def bootstrap(alerts: Alerts, measures: dict[str, np.ndarray], seed: int, n: int = BOOTSTRAP) -> dict[str, list[float]]:
    rng = np.random.default_rng(seed)
    samples: dict[str, list[float]] = {}
    for _ in range(n):
        i = rng.integers(0, len(alerts), len(alerts))
        for name, value in rates(alerts.is_attack[i], alerts.severity[i], measures["rank"][i],
                                 measures["acceptable"][i]).items():
            samples.setdefault(name, []).append(value)
    return {name: [round(float(np.nanpercentile(v, 2.5)), 4), round(float(np.nanpercentile(v, 97.5)), 4)]
            for name, v in samples.items()}


def paired_difference(alerts: Alerts, base: np.ndarray, proposed: np.ndarray, seed: int) -> dict[str, Any]:
    """H1: false escalation rate, baseline minus proposed. H2: true alerts the baseline escalated that the
    proposed system deprioritized. Both with 95% bootstrap intervals over the same resamples."""
    def h1(i: np.ndarray) -> float:
        benign = ~alerts.is_attack[i]
        return float((base[i][benign] >= RANK["warn"]).mean() - (proposed[i][benign] >= RANK["warn"]).mean()) \
            if benign.any() else float("nan")

    def h2(i: np.ndarray) -> float:
        attack = alerts.is_attack[i]
        return float(((base[i] >= RANK["escalate"]) & (proposed[i] == RANK["deprioritized"]))[attack].mean()) \
            if attack.any() else float("nan")

    rng = np.random.default_rng(seed)
    everything = np.arange(len(alerts))
    draws = [rng.integers(0, len(alerts), len(alerts)) for _ in range(BOOTSTRAP)]
    out = {}
    for name, fn in (("h1_false_escalation_reduction", h1), ("h2_true_alerts_newly_deprioritized", h2)):
        values = [fn(i) for i in draws]
        out[name] = {"value": round(fn(everything), 4),
                     "ci95": [round(float(np.nanpercentile(values, 2.5)), 4),
                              round(float(np.nanpercentile(values, 97.5)), 4)]}
    return out


def trust_measures(alerts: Alerts, scores: np.ndarray) -> dict[str, Any]:
    y = alerts.is_attack.astype(float)
    p = scores / 100
    bins = []
    for low in np.arange(0, 1, 0.1):
        mask = (p >= low) & ((p < low + 0.1) | ((low >= 0.9) & (p <= 1)))
        if mask.any():
            bins.append({"low": round(float(low), 1), "count": int(mask.sum()), "mean_trust": round(float(p[mask].mean()), 4),
                         "true_alert_rate": round(float(y[mask].mean()), 4)})
    per_class = {}
    for label in sorted(set(alerts.true_label)):
        s = scores[alerts.true_label == label]
        per_class[label] = {"count": int(len(s)), "mean": round(float(s.mean()), 2),
                            **{f"p{q}": round(float(np.percentile(s, q)), 2) for q in (10, 50, 90)}}
    both = 0 < y.sum() < len(y)
    return {"roc_auc": round(float(roc_auc_score(y, scores)), 4) if both else None,
            "roc_auc_note": None if both else "needs both true and false alerts",
            "brier_trust_over_100": round(float(np.mean((p - y) ** 2)), 6) if len(y) else None,
            "reliability_bins": bins, "score_distribution_by_true_class": per_class}


# --- Trust weight calibration ----------------------------------------------------------------------


def weight_grid(step: float = 0.05) -> np.ndarray:
    """Every non-negative weight set over the seven factors in steps of `step` that sums to 1."""
    n = round(1 / step)
    rows = []
    for bars in itertools.combinations(range(n + len(FACTORS) - 1), len(FACTORS) - 1):
        cuts = (-1, *bars, n + len(FACTORS) - 1)
        rows.append([cuts[k + 1] - cuts[k] - 1 for k in range(len(FACTORS))])
    return np.array(rows, dtype=float) / n


def calibrate_weights(rows: list[TrustInputs], attack: np.ndarray, defaults: WeightSet, version: str,
                      step: float = 0.05, chunk: int = 2000) -> dict[str, Any]:
    """Lowest Brier score of trust/100 against "real attack", missing factors handled as at runtime
    (dropped from numerator and denominator); ties go to the set closest to the defaults (L1)."""
    values = np.array([[r.factors[f].value if r.factors[f].value is not None else 0.0 for f in FACTORS] for r in rows])
    present = np.array([[r.factors[f].value is not None for f in FACTORS] for r in rows], dtype=float)
    y = attack.astype(float)
    grid = weight_grid(step)
    brier = np.empty(len(grid))
    for start in range(0, len(grid), chunk):
        w = grid[start:start + chunk].T
        numerator, denominator = values @ w, present @ w
        trust = np.divide(numerator, denominator, out=np.zeros_like(numerator), where=denominator > 0)
        brier[start:start + chunk] = np.mean((trust - y[:, None]) ** 2, axis=0)
    default = np.array([defaults.weights[f] for f in FACTORS])
    best = np.flatnonzero(np.isclose(brier, brier.min(), rtol=0, atol=1e-12))
    distance = np.abs(grid[best] - default).sum(axis=1)
    chosen = grid[best[np.argmin(distance)]]
    weights = {f: round(float(v), 2) for f, v in zip(FACTORS, chosen)}
    return {"weight_set": WeightSet(version=version, weights=weights), "brier": round(float(brier.min()), 6),
            "default_brier": round(float(brier[np.argmin(np.abs(grid - default).sum(axis=1))]), 6),
            "tied_sets": int(len(best)), "searched_sets": int(len(grid)), "step": step,
            "note": "factors that are null for every alert get no information; their weights are set by the tie rule"}


# --- One seed --------------------------------------------------------------------------------------


def run_seed(seed: int, prepared: tuple[pd.DataFrame, dict[str, Any]], args: argparse.Namespace,
             config: TrustConfig, policy: Any, reference: dict[str, Any], model_dir: Path) -> dict[str, Any]:
    options = TrainingOptions(seed=seed, split_seed=args.split_seed, max_rows_per_class=args.max_rows_per_class,
                              include_destination_port=not args.exclude_destination_port, max_iter=args.max_iter)
    trained = train(args.data, model_dir, options, prepared=prepared)
    model = joblib.load(trained.artifact_path)
    table = prepared[0]
    features = feature_names(options.include_destination_port)
    validation, test = (table[table["split"] == s] for s in ("validation", "test"))

    probabilities = model["pipeline"].predict_proba(test[features])
    classes = list(model["classes"])
    y_test = test["label"].to_numpy()
    predicted = np.array(classes)[probabilities.argmax(axis=1)]
    detection = classification_metrics(y_test, predicted, classes)
    for c in classes:
        recall = detection["per_class"][c]["recall"]
        detection["per_class"][c]["false_negative_rate"] = round(1 - recall, 4) if detection["per_class"][c]["support"] else None
    calibration = calibration_metrics(y_test, probabilities, classes)

    val_alerts, test_alerts = make_alerts(model, validation, features), make_alerts(model, test, features)
    precision = seeded_precision(val_alerts, config)
    defaults = config.weight_set()
    calibration_rows = factor_rows(val_alerts, Variant("validation", defaults), config, precision, args.raw_retained, seed)
    calibrated = calibrate_weights(calibration_rows, val_alerts.is_attack, defaults, f"{defaults.version}-cal-s{seed}")
    equal = WeightSet(version="equal", weights={f: 1 / len(FACTORS) for f in FACTORS})
    variants = [Variant("proposed", defaults), Variant("no_consensus", defaults, consensus=False),
                Variant("equal_weights", equal), Variant("calibrated_weights", calibrated["weight_set"]),
                Variant("uncalibrated_detection_confidence", defaults, raw_confidence=True),
                Variant("sensitivity_intel_10pct_wrong", defaults, intel_error_rate=0.10),
                Variant("sensitivity_intel_30pct_wrong", defaults, intel_error_rate=0.30)]

    systems: dict[str, Any] = {}
    base_actions = np.array([baseline_action(s, args.external_source) for s in test_alerts.severity], dtype=object)
    base = decision_measures(test_alerts, base_actions, reference)
    systems["baseline"] = {"decisions": tally(base_actions),
                           "rates": rates(test_alerts.is_attack, test_alerts.severity, base["rank"], base["acceptable"]),
                           "ci95": bootstrap(test_alerts, base, seed)}
    proposed_rank = None
    for variant in variants:
        outcome = run_variant(test_alerts, variant, config, policy, precision, args, seed)
        measures = decision_measures(test_alerts, outcome["actions"], reference)
        systems[variant.name] = {
            "weight_set": variant.weights.model_dump(),
            "decisions": tally(outcome["actions"]),
            "rules": tally(outcome["rules"]),
            "rates": rates(test_alerts.is_attack, test_alerts.severity, measures["rank"], measures["acceptable"]),
            "ci95": bootstrap(test_alerts, measures, seed),
            "trust": trust_measures(test_alerts, outcome["scores"]),
            "coverage_mean": round(float(outcome["coverage"].mean()), 4) if len(test_alerts) else None}
        if variant.name == "proposed":
            proposed_rank = measures["rank"]
            again = run_variant(test_alerts, variant, config, policy, precision, args, seed)
            systems["proposed"]["determinism"] = {
                "alerts": len(test_alerts),
                "score_mismatches": int((again["scores"] != outcome["scores"]).sum()),
                "decision_mismatches": int((again["actions"] != outcome["actions"]).sum()),
                "input_hash_mismatches": sum(a != b for a, b in zip(again["input_hashes"], outcome["input_hashes"]))}
    hypotheses = paired_difference(test_alerts, base["rank"], proposed_rank, seed) if len(test_alerts) else {}
    return {"seed": seed, "model_sha256": trained.artifact_sha256, "detection": detection,
            "calibration": {"method": model["calibration_method"], **calibration},
            "alerts": {"validation": len(val_alerts), "test": len(test_alerts),
                       "test_true": int(test_alerts.is_attack.sum()), "test_false": int((~test_alerts.is_attack).sum())},
            "historical_precision": precision, "weight_calibration": {**calibrated, "weight_set": calibrated["weight_set"].model_dump()},
            "systems": systems, "hypotheses": hypotheses}


# --- Summary -----------------------------------------------------------------------------------------


def mean_std(values: list[float]) -> dict[str, float | None]:
    clean = [v for v in values if v is not None and not np.isnan(v)]
    if not clean:
        return {"mean": None, "std": None, "n": 0}
    return {"mean": round(float(np.mean(clean)), 4), "std": round(float(np.std(clean, ddof=1)), 4) if len(clean) > 1 else 0.0,
            "n": len(clean)}


def summarise(seeds: list[dict[str, Any]]) -> dict[str, Any]:
    systems = list(seeds[0]["systems"])
    measures = list(seeds[0]["systems"]["baseline"]["rates"])
    return {
        "ml": {"macro_f1": mean_std([s["detection"]["macro_f1"] for s in seeds]),
               "benign_false_positive_rate": mean_std([s["detection"]["benign_false_positive_rate"] for s in seeds]),
               "ece": mean_std([s["calibration"]["ece"] for s in seeds]),
               "brier": mean_std([s["calibration"]["brier"] for s in seeds])},
        "systems": {name: {m: mean_std([s["systems"][name]["rates"][m] for s in seeds]) for m in measures}
                    for name in systems},
        "trust_roc_auc": {name: mean_std([s["systems"][name]["trust"]["roc_auc"] for s in seeds])
                          for name in systems if name != "baseline"},
        "hypotheses": {h: mean_std([s["hypotheses"][h]["value"] for s in seeds if s["hypotheses"]])
                       for h in ("h1_false_escalation_reduction", "h2_true_alerts_newly_deprioritized")},
        "determinism_mismatches": sum(sum(v for k, v in s["systems"]["proposed"]["determinism"].items() if k != "alerts")
                                      for s in seeds),
    }


def markdown(result: dict[str, Any]) -> str:
    p, s = result["provenance"], result["summary"]
    lines = []
    if p["synthetic"]:
        lines += ["> **SYNTHETIC DATA — pipeline check only.** These numbers come from generated flows and say "
                  "nothing about detection on real traffic. They are not results.", ""]
    lines += [f"# Phase 6 experiment — {p['dataset']['dataset']}", "",
              f"Run {p['started_at']} · code `{p['code_sha256'][:12]}` · seeds {p['seeds']} (split seed {p['split_seed']}) · "
              f"scikit-learn {p['sklearn']} · dataset {'pinned' if p['dataset']['pinned'] else 'NOT pinned in datasets.yaml'}", "",
              "Mean ± standard deviation over the model seeds; test split only. 95% bootstrap intervals for each seed "
              "are in results.json.", "", "## ML detector", "",
              "| Measure | Mean | Std |", "| --- | --- | --- |"]
    for name, v in s["ml"].items():
        lines.append(f"| {name} | {v['mean']} | {v['std']} |")
    lines += ["", "## Decisions: baseline vs trust-aware and ablations", "",
              "| System | Decision accuracy | False escalation rate | Missed escalation rate | True alerts deprioritized "
              "| Workload share | Trust ROC-AUC |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for name, m in s["systems"].items():
        auc = s["trust_roc_auc"].get(name, {"mean": "—"})["mean"]
        lines.append(f"| {name} | " + " | ".join(f"{m[k]['mean']} ± {m[k]['std']}" for k in (
            "decision_accuracy", "false_escalation_rate", "missed_escalation_rate", "true_alerts_deprioritized",
            "workload_share")) + f" | {auc} |")
    h = s["hypotheses"]
    lines += ["", "## Hypotheses (stated before the run; either may be false)", "",
              f"- H1, false escalation rate baseline minus proposed (positive supports H1): "
              f"{h['h1_false_escalation_reduction']['mean']} ± {h['h1_false_escalation_reduction']['std']}",
              f"- H2, share of true alerts the baseline escalated but the proposed system deprioritized: "
              f"{h['h2_true_alerts_newly_deprioritized']['mean']} ± {h['h2_true_alerts_newly_deprioritized']['std']}",
              f"- Determinism check (trust and decisions computed twice): {s['determinism_mismatches']} mismatches", "",
              "## Conditions", "", *[f"- {c}" for c in result["conditions"]], ""]
    return "\n".join(lines)


def run(args: argparse.Namespace, synthetic: bool = False) -> dict[str, Any]:
    args.out.mkdir(parents=True, exist_ok=True)
    provenance = {"started_at": datetime.now(timezone.utc).isoformat(), "code_sha256": code_sha256(),
                  "dataset": check_manifest(args.dataset, args.data), "seeds": args.seeds, "split_seed": args.split_seed,
                  "python": platform.python_version(), "sklearn": sklearn.__version__, "synthetic": synthetic}
    config, policy, reference = load_trust_config(), load_policy(), load_reference()
    provenance.update({"trust_config_version": config.version, "policy_version": policy.policy_version,
                       "reference_table": {"version": reference["version"], "sha256": reference["sha256"]}})
    options = TrainingOptions(seed=args.split_seed, split_seed=args.split_seed, max_rows_per_class=args.max_rows_per_class,
                              include_destination_port=not args.exclude_destination_port)
    prepared = prepare_table(args.data, options)
    seeds = []
    for seed in args.seeds:
        print(f"seed {seed}: training and evaluating ...", file=sys.stderr)
        seeds.append(run_seed(seed, prepared, args, config, policy, reference, args.out / "models"))
    result = {"provenance": provenance, "preprocessing": prepared[1], "summary": summarise(seeds), "seeds": seeds,
              "conditions": [
                  "source reputation null in the main experiment; simulated only in the sensitivity rows",
                  "historical detector precision seeded from validation labels (labelled seeded)",
                  "one detector (ML) on flow records, so agent consensus is null except where simulated intel contradicts",
                  f"evidence quality offline: complete records, raw retained = {args.raw_retained}",
                  "information freshness 1 (each flow replayed at its own time)",
                  f"internal_host_involved = {args.internal_target}, source_external = {args.external_source} for every alert",
                  "calibrated weights fitted on the validation split; they are reported, not written to trust.yaml",
                  f"destination port {'excluded' if args.exclude_destination_port else 'included'} as a feature"]}
    (args.out / "results.json").write_text(json.dumps(result, indent=1, default=str))
    (args.out / "results.md").write_text(markdown(result))
    return result


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m evaluation.experiment", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    hasher = sub.add_parser("hash", help="print SHA-256 lines for datasets.yaml")
    hasher.add_argument("files", nargs="+", type=Path)
    for name in ("run", "synthetic-check"):
        p = sub.add_parser(name)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--seeds", type=int, nargs="+", default=list(DEFAULT_SEEDS))
        p.add_argument("--split-seed", type=int, default=42)
        p.add_argument("--max-rows-per-class", type=int, default=None)
        p.add_argument("--max-iter", type=int, default=200)
        p.add_argument("--exclude-destination-port", action="store_true")
        p.add_argument("--raw-retained", type=float, default=1.0, choices=[0.0, 1.0])
        p.add_argument("--external-source", action=argparse.BooleanOptionalAction, default=True)
        p.add_argument("--internal-target", action=argparse.BooleanOptionalAction, default=True)
        if name == "run":
            p.add_argument("--dataset", required=True)
            p.add_argument("--data", type=Path, nargs="+", required=True)
        else:
            p.add_argument("--rows", type=int, default=40_000)
    args = parser.parse_args(argv)
    if args.command == "hash":
        for f in args.files:
            print(f"    {f.name}: {sha256_file(f)}")
        return
    if args.command == "synthetic-check":
        from evaluation.synthetic import write
        args.dataset, args.data = "synthetic", [write(args.out / "synthetic_flows.csv", rows=args.rows)]
        result = run(args, synthetic=True)
    else:
        result = run(args)
    print(json.dumps(result["summary"], indent=1))
    print(f"\nwritten: {args.out / 'results.json'} and {args.out / 'results.md'}")


if __name__ == "__main__":
    main()
