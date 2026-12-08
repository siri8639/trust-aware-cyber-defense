"""ML detector: scores stored flow events with the active model (design: "ML detection").

- Only PCAP flows and Zeek conn records are scored, and only when every feature is
  available; the rest are counted as "not scored", never filled in.
- Detection confidence is the calibrated probability of the predicted attack class.
  Flows predicted as the same attack class between the same source and destination,
  from the same sensor, form one alert; its detection confidence is the mean of those
  flows' calibrated probabilities (minimum and maximum are kept in the basis).
- A model whose test ECE exceeded 0.05 produces alerts with an "uncalibrated" basis
  and a low-detection-confidence flag.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any

import numpy as np
import pandas as pd

from app.detection.rules_engine import EventRecord, RuleContext
from app.detection.scoring import severity_for
from app.ml.features import features_from_event
from app.ml.registry import LoadedModel
from app.models.enums import AttackCategory, DetectionMethod
from app.schemas.alerts import AlertCandidate, AlertEntity

ML_DETECTOR = "ml_classifier"
SCORED_EVENT_TYPES = ("pcap.flow", "zeek.conn")


def detect_ml(records: Sequence[EventRecord], model: LoadedModel,
              ctx: RuleContext) -> tuple[list[AlertCandidate], str | None]:
    rows, scored = [], []
    candidates = [r for r in records if r.event_type in SCORED_EVENT_TYPES]
    for record in candidates:
        features = features_from_event(record.event_type, record.protocol, record.destination_port, record.metadata,
                                       model.include_destination_port)
        if features is not None:
            rows.append([features[name] for name in model.features])
            scored.append(record)
    not_scored = len(candidates) - len(scored)
    note = (f"scored {len(scored)} flow event(s); {not_scored} not scored because a feature was unavailable"
            if not_scored else f"scored {len(scored)} flow event(s)")
    if not scored:
        return [], note

    probabilities = model.pipeline.predict_proba(pd.DataFrame(rows, columns=model.features))
    classes = np.array(model.classes)
    predicted = classes[probabilities.argmax(axis=1)]
    confidence = probabilities.max(axis=1)

    groups: dict[tuple, list[tuple[EventRecord, float]]] = defaultdict(list)
    for record, label, p in zip(scored, predicted, confidence):
        if label != "benign":
            groups[(record.source_name, str(label), record.source_ip, record.destination_ip)].append((record, float(p)))

    alerts = []
    for (source_name, label, src, dst), members in groups.items():
        members.sort(key=lambda m: (m[0].timestamp is None, m[0].timestamp or 0, m[0].id))
        probs = [p for _, p in members]
        category = AttackCategory(label) if label in AttackCategory._value2member_map_ else AttackCategory.OTHER
        basis: dict[str, Any] = {
            "method": "calibrated_probability", "aggregation": "mean over the group's flows",
            "mean": round(float(np.mean(probs)), 4), "min": round(min(probs), 4), "max": round(max(probs), 4),
            "flows": len(probs), "calibration_method": model.calibration_method, "test_ece": model.ece,
            "calibrated": model.calibrated, "provisional": True,
            "note": "model trained on a dataset sample; measured on its own test split, not the Phase 6 experiment"}
        flags = [] if model.calibrated else ["uncalibrated", "low_detection_confidence"]
        if not model.calibrated:
            basis["warning"] = "test ECE above 0.05: probabilities are not reliable"
        severity, severity_basis = severity_for(category, ctx.config, target_ip=dst,
                                                critical_assets=ctx.critical_assets)
        timed = [m[0].timestamp for m in members if m[0].timestamp is not None]
        roots = {m[0].root for m in members}
        ports = {m[0].destination_port for m in members}
        alerts.append(AlertCandidate(
            category=category, detection_confidence=round(float(np.mean(probs)), 4), confidence_basis=basis,
            severity=severity, severity_basis=severity_basis, method=DetectionMethod.ML,
            detection_source=source_name, detector_id=ML_DETECTOR, detector_version=f"{model.name}:{model.version}",
            model_version_id=model.id,
            entity=AlertEntity(source_ip=src, destination_ip=dst,
                               destination_port=ports.pop() if len(ports) == 1 else None),
            window_start=min(timed) if timed else None, window_end=max(timed) if timed else None,
            measurement={"predicted_class": label, "flows": len(members), "model_sha256": model.sha256},
            event_ids=[m[0].id for m in members], event_count=len(members),
            evidence_root_ids=list(roots), evidence_root_count=len(roots), flags=flags))
    return alerts, note
