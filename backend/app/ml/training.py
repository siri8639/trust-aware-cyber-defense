"""ML training on CICIDS2017 flow CSVs (design: "ML detection", "Dataset", "Preprocessing and features",
"Splits and leakage control").

Steps, each logged with counts in the training report:
  1. Read the CSVs (SHA-256 of every file recorded), keep only the needed columns.
  2. Map labels to project classes; drop unknown labels and DistriNet "Attempted" flows.
  3. Drop rows with missing or infinite values or an unreadable timestamp.
  4. Optional sample: at most N rows per class (seeded) - "ML training on a dataset sample".
  5. Remove exact duplicate flows (same features and label).
  6. Group flows into 5-minute time blocks; whole blocks go to one split, 60/20/20,
     balancing each class across splits where block sizes allow.
  7. Train HistGradientBoostingClassifier with balanced class weights on the training
     split only, inside one scikit-learn pipeline; then freeze it.
  8. Calibrate on the validation split with CalibratedClassifierCV: isotonic when every
     class has at least 1,000 validation flows, sigmoid (Platt) otherwise.
  9. Evaluate on the test split: per-class precision, recall, F1, false-positive rate,
     Brier score, expected calibration error (ECE) and reliability-diagram data.
     If ECE > 0.05 the model is marked uncalibrated; its alerts carry that basis and a
     low-detection-confidence flag.

This run's test split belongs to the sample run. The Phase 6 experiment fixes its own
frozen test split, used once.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import Pipeline

from app.ml.features import (BASE_FEATURES, DERIVED_FEATURES, FEATURE_SPEC_VERSION, FLAGS, derive,
                             feature_names, map_label, resolve_columns)

BLOCK_MINUTES = 5
SPLITS = (("train", 0.6), ("validation", 0.2), ("test", 0.2))
ISOTONIC_MIN_SAMPLES = 1000
ECE_ACCEPTANCE = 0.05
ECE_BINS = 15


@dataclass(frozen=True)
class TrainingOptions:
    name: str = "cicids2017"
    version: str = "1"
    seed: int = 42
    max_rows_per_class: int | None = None
    include_destination_port: bool = True
    max_iter: int = 200
    # Seed for sampling and the time-block split. None means "same as seed". The Phase 6 experiment fixes it,
    # so every model seed is trained and tested on one frozen split.
    split_seed: int | None = None

    @property
    def data_seed(self) -> int:
        return self.seed if self.split_seed is None else self.split_seed


@dataclass
class TrainingResult:
    artifact_path: Path
    artifact_sha256: str
    dataset_hashes: dict[str, Any]
    training_settings: dict[str, Any]
    metrics: dict[str, Any]
    report: dict[str, Any] = field(default_factory=dict)


class TrainingError(Exception):
    """Training cannot proceed; the message says why."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- Loading -----------------------------------------------------------------------------


def load_flows(paths: list[Path], options: TrainingOptions) -> tuple[pd.DataFrame, dict[str, Any]]:
    frames, report = [], {"files": {}, "rows_read": 0, "dropped_unknown_label": 0, "dropped_attempted": 0,
                          "dropped_missing_or_infinite": 0, "dropped_bad_timestamp": 0}
    for path in paths:
        if not path.is_file():
            raise TrainingError(f"{path}: file not found")
        try:
            header = pd.read_csv(path, nrows=0, encoding="latin-1").columns.tolist()
            columns = resolve_columns(header)
            raw = pd.read_csv(path, usecols=list(columns.values()), encoding="latin-1", low_memory=False)
        except ValueError as error:  # includes pandas parser errors and missing columns
            raise TrainingError(f"{path.name}: {str(error)[:300]}") from None
        except OSError as error:
            raise TrainingError(f"{path.name}: cannot be read ({type(error).__name__})") from None
        raw = raw.rename(columns={v: k for k, v in columns.items()})
        report["files"][path.name] = {"sha256": sha256_file(path), "rows": len(raw)}
        report["rows_read"] += len(raw)

        labels = raw["label"].astype(str)
        mapped = labels.map(map_label)
        attempted = labels.str.lower().str.contains("attempted")
        report["dropped_attempted"] += int(attempted.sum())
        report["dropped_unknown_label"] += int((mapped.isna() & ~attempted).sum())
        raw = raw.assign(label=mapped)[mapped.notna()]

        numeric = [c for c in raw.columns if c not in ("label", "timestamp")]
        raw[numeric] = raw[numeric].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
        bad = raw[numeric].isna().any(axis=1) | (raw[numeric] < 0).any(axis=1)
        report["dropped_missing_or_infinite"] += int(bad.sum())
        raw = raw[~bad]
        stamps = pd.to_datetime(raw["timestamp"], format="mixed", errors="coerce", dayfirst=False)
        report["dropped_bad_timestamp"] += int(stamps.isna().sum())
        raw = raw.assign(timestamp=stamps)[stamps.notna()]
        frames.append(raw)
    if not frames or sum(len(f) for f in frames) == 0:
        raise TrainingError("no usable rows in the given files")
    flows = pd.concat(frames, ignore_index=True)

    table = pd.DataFrame({
        "timestamp": flows["timestamp"], "label": flows["label"],
        "destination_port": flows["destination_port"].astype(float), "protocol": flows["protocol"].astype(float),
        "duration": flows["duration_us"].astype(float) / 1_000_000,
        "packets_fwd": flows["packets_fwd"].astype(float), "packets_bwd": flows["packets_bwd"].astype(float),
        "payload_bytes_fwd": flows["payload_bytes_fwd"].astype(float),
        "payload_bytes_bwd": flows["payload_bytes_bwd"].astype(float),
        **{f"flag_{f}": (flows[f"flag_{f}"].astype(float) > 0).astype(float) for f in FLAGS}})
    for name, values in derive({c: table[c] for c in BASE_FEATURES}).items():
        if name in DERIVED_FEATURES:
            table[name] = values
    return table, report


def _sample(table: pd.DataFrame, options: TrainingOptions, report: dict[str, Any]) -> pd.DataFrame:
    if options.max_rows_per_class is None:
        return table
    parts = [group.sample(n=min(len(group), options.max_rows_per_class), random_state=options.data_seed)
             for _, group in table.groupby("label")]
    sampled = pd.concat(parts).sort_index()
    report["sampled_rows"] = len(sampled)
    return sampled


def split_by_time_blocks(table: pd.DataFrame, seed: int) -> pd.Series:
    """Whole 5-minute blocks go to one split; blocks are assigned to keep each class near 60/20/20."""
    blocks = table["timestamp"].dt.floor(f"{BLOCK_MINUTES}min")
    counts = pd.crosstab(blocks, table["label"])
    rng = np.random.default_rng(seed)
    order = counts.index.to_numpy()[rng.permutation(len(counts))]
    totals = counts.sum()
    assigned: dict[str, pd.Series] = {name: pd.Series(0.0, index=counts.columns) for name, _ in SPLITS}
    block_split: dict[Any, str] = {}
    for block in order:
        row = counts.loc[block]
        # The split whose class shares are furthest below target, weighted by this block's flows.
        def need(name: str, share: float) -> float:
            target = totals * share
            gap = ((target - assigned[name]).clip(lower=0) / totals.replace(0, 1)) * row
            return float(gap.sum())
        best = max(SPLITS, key=lambda s: (need(*s), s[1]))[0]
        assigned[best] = assigned[best] + row
        block_split[block] = best
    return blocks.map(block_split)


# --- Metrics -----------------------------------------------------------------------------


def calibration_metrics(y_true: np.ndarray, probabilities: np.ndarray, classes: list[str]) -> dict[str, Any]:
    index = {c: i for i, c in enumerate(classes)}
    onehot = np.zeros_like(probabilities)
    onehot[np.arange(len(y_true)), [index[y] for y in y_true]] = 1
    brier = float(np.mean(np.sum((probabilities - onehot) ** 2, axis=1)))
    confidence = probabilities.max(axis=1)
    correct = (np.array(classes)[probabilities.argmax(axis=1)] == y_true).astype(float)
    edges = np.linspace(0, 1, ECE_BINS + 1)
    bins, ece = [], 0.0
    for low, high in zip(edges[:-1], edges[1:]):
        mask = (confidence > low) & (confidence <= high)
        if mask.any():
            gap = abs(correct[mask].mean() - confidence[mask].mean())
            ece += mask.mean() * gap
            bins.append({"low": round(low, 4), "high": round(high, 4), "count": int(mask.sum()),
                         "mean_confidence": round(float(confidence[mask].mean()), 4),
                         "accuracy": round(float(correct[mask].mean()), 4)})
    return {"brier": round(brier, 6), "ece": round(float(ece), 6), "reliability_bins": bins}


def classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict[str, Any]:
    precision, recall, f1, support = precision_recall_fscore_support(y_true, y_pred, labels=classes, zero_division=0)
    per_class = {c: {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f), 4),
                     "support": int(s)} for c, p, r, f, s in zip(classes, precision, recall, f1, support)}
    benign = y_true == "benign"
    fpr = float(((y_pred != "benign") & benign).sum() / benign.sum()) if benign.any() else None
    for c in classes:  # per-class FPR: flows of other classes predicted as c
        others = y_true != c
        per_class[c]["false_positive_rate"] = round(float(((y_pred == c) & others).sum() / others.sum()), 6) \
            if others.any() else None
    return {"per_class": per_class, "accuracy": round(float((y_true == y_pred).mean()), 4),
            "macro_f1": round(float(np.mean(f1[support > 0])) if (support > 0).any() else 0.0, 4),
            "benign_false_positive_rate": round(fpr, 6) if fpr is not None else None,
            "confusion_matrix": {"labels": classes,
                                 "matrix": confusion_matrix(y_true, y_pred, labels=classes).tolist()}}


# --- Training ----------------------------------------------------------------------------


def prepare_table(paths: list[Path], options: TrainingOptions) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load, sample, de-duplicate and split. Training and the Phase 6 experiment both use this, so the same
    files and options always give the same train, validation and test rows."""
    table, report = load_flows(paths, options)
    table = _sample(table, options, report)
    features = feature_names(options.include_destination_port)
    before = len(table)
    table = table.drop_duplicates(subset=[*features, "label"])
    report["duplicates_removed"] = before - len(table)
    table = table.assign(split=split_by_time_blocks(table, options.data_seed))
    sizes = pd.crosstab(table["label"], table["split"]).reindex(columns=[s for s, _ in SPLITS], fill_value=0)
    report["split_sizes"] = {label: {k: int(v) for k, v in row.items()} for label, row in sizes.iterrows()}
    report["time_blocks"] = int(table["timestamp"].dt.floor(f"{BLOCK_MINUTES}min").nunique())
    return table, report


def train(paths: list[Path], model_dir: Path, options: TrainingOptions,
          prepared: tuple[pd.DataFrame, dict[str, Any]] | None = None) -> TrainingResult:
    """`prepared` is prepare_table's result for the same paths and options (saves reloading the files)."""
    table, report = prepared if prepared is not None else prepare_table(paths, options)
    report = json.loads(json.dumps(report, default=str))  # a copy: this run's settings must not leak into the next
    features = feature_names(options.include_destination_port)

    train_set, validation, test = (table[table["split"] == name] for name, _ in SPLITS)
    classes = sorted(train_set["label"].unique())
    missing = [c for c in classes if (validation["label"] == c).sum() == 0 or (test["label"] == c).sum() == 0]
    if missing:
        raise TrainingError("these classes have no flows in the validation or test split (their time blocks all "
                            f"fell into one split): {', '.join(missing)}. Use more data or a larger sample.")
    unseen = sorted((set(validation["label"]) | set(test["label"])) - set(classes))
    if unseen:
        raise TrainingError(f"these classes appear only outside the training split: {', '.join(unseen)}")

    model = Pipeline([("classifier", HistGradientBoostingClassifier(
        class_weight="balanced", max_iter=options.max_iter, random_state=options.seed))])
    model.fit(train_set[features], train_set["label"])

    validation_counts = validation["label"].value_counts()
    method = "isotonic" if all(validation_counts.get(c, 0) >= ISOTONIC_MIN_SAMPLES for c in classes) else "sigmoid"
    calibrated = CalibratedClassifierCV(FrozenEstimator(model), method=method)
    calibrated.fit(validation[features], validation["label"])

    y_test = test["label"].to_numpy()
    raw_probabilities = model.predict_proba(test[features])
    probabilities = calibrated.predict_proba(test[features])
    model_classes = [str(c) for c in calibrated.classes_]
    predictions = np.array(model_classes)[probabilities.argmax(axis=1)]
    calibration = calibration_metrics(y_test, probabilities, model_classes)
    metrics = {
        "split": "test split of this sample run (not the Phase 6 frozen test split)",
        **classification_metrics(y_test, predictions, model_classes),
        "calibration": {"method": method, **calibration, "acceptance_ece": ECE_ACCEPTANCE,
                        "calibrated": calibration["ece"] <= ECE_ACCEPTANCE,
                        "uncalibrated_ece": calibration_metrics(y_test, raw_probabilities, model_classes)["ece"],
                        "validation_counts": {c: int(validation_counts.get(c, 0)) for c in classes}},
    }

    artifact = {"pipeline": calibrated, "features": features, "classes": model_classes,
                "feature_spec_version": FEATURE_SPEC_VERSION, "sklearn_version": sklearn.__version__,
                "include_destination_port": options.include_destination_port,
                "calibrated": metrics["calibration"]["calibrated"], "ece": calibration["ece"],
                "calibration_method": method}
    model_dir.mkdir(parents=True, exist_ok=True)
    temporary = model_dir / f".{uuid.uuid4().hex}.partial"
    joblib.dump(artifact, temporary)
    digest = sha256_file(temporary)
    final = model_dir / f"{digest}.joblib"
    os.replace(temporary, final)

    settings = {"options": options.__dict__, "classifier": "HistGradientBoostingClassifier",
                "class_weight": "balanced", "features": features, "feature_spec_version": FEATURE_SPEC_VERSION,
                "sklearn_version": sklearn.__version__, "split": "5-minute time blocks, 60/20/20",
                "calibration_method": method, "preprocessing": report}
    return TrainingResult(artifact_path=final, artifact_sha256=digest,
                          dataset_hashes={name: info["sha256"] for name, info in report["files"].items()},
                          training_settings=json.loads(json.dumps(settings, default=str)), metrics=metrics,
                          report=report)
