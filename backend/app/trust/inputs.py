"""Measures the seven trust factors for one alert as of a given time (design: "Factor definitions").

Everything is read "as of" the evaluation time: feedback, assessments and alerts recorded
after it are ignored, so an old score can be recomputed exactly. A factor without data
is returned as null with the reason.
"""

from __future__ import annotations

import hashlib
import math
from datetime import datetime
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models import AgentExecution, Alert, AnalystFeedback, IngestionJob, NetworkEvent
from app.models.enums import FeedbackType
from app.trust.config import TrustConfig
from app.trust.engine import FactorValue, TrustInputs

MAX_EVENTS_FOR_QUALITY = 1000


def _null(reason: str, **basis: Any) -> FactorValue:
    return FactorValue(value=None, missing_reason=reason, basis=basis)


def _when(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text) if text else None


def latest_assessment(session: Session, alert_id: int, as_of: datetime) -> dict[str, Any] | None:
    execution = session.scalars(select(AgentExecution).where(
        AgentExecution.agent_name == "threat_analysis", AgentExecution.input_reference == f"alert:{alert_id}",
        AgentExecution.created_at <= as_of).order_by(AgentExecution.id.desc()).limit(1)).first()
    if execution is None or not execution.output or execution.output.get("status") != "succeeded":
        return None
    return execution.output.get("payload")


# --- Individual factors ------------------------------------------------------------------


def source_reliability(alert: Alert, config: TrustConfig) -> tuple[FactorValue, list[str]]:
    key = f"{alert.detector_id}/{alert.detection_source}"
    prior = config.source_reliability.get(key)
    if prior is None:
        return _null(f"sensor class {key} is not in the configuration", sensor_class=key), ["unknown_source"]
    return FactorValue(value=prior, basis={"sensor_class": key, "prior": prior, "provisional": True}), []


def historical_precision(session: Session, alert: Alert, config: TrustConfig, as_of: datetime) -> FactorValue:
    def same(column: Any, value: Any) -> Any:
        return column.is_(None) if value is None else column == value

    counts = dict(session.execute(
        select(AnalystFeedback.feedback_type, func.count())
        .join(Alert, Alert.id == AnalystFeedback.alert_id)
        .where(Alert.detector_id == alert.detector_id, same(Alert.rule_id, alert.rule_id),
               same(Alert.rule_version, alert.rule_version), same(Alert.model_version_id, alert.model_version_id),
               AnalystFeedback.verified.is_(True), AnalystFeedback.created_at < as_of,
               or_(AnalystFeedback.voided.is_(False), AnalystFeedback.voided_at > as_of),
               AnalystFeedback.feedback_type.in_([FeedbackType.TRUE_POSITIVE, FeedbackType.FALSE_POSITIVE]))
        .group_by(AnalystFeedback.feedback_type)).all())
    tp, fp = counts.get(FeedbackType.TRUE_POSITIVE, 0), counts.get(FeedbackType.FALSE_POSITIVE, 0)
    basis = {"true_positives": tp, "false_positives": fp, "detector": alert.detector_id, "rule": alert.rule_id,
             "rule_version": alert.rule_version, "formula": "(1 + TP) / (2 + TP + FP)"}
    needed = config.historical_precision.min_verified_outcomes
    if tp + fp < needed:
        return _null(f"only {tp + fp} verified outcome(s) for this detector and rule version (needs {needed})", **basis)
    return FactorValue(value=round((1 + tp) / (2 + tp + fp), 6), basis=basis)


def reputation(assessment: dict[str, Any] | None) -> tuple[FactorValue, list[str], float | None]:
    """(factor, flags, intel age in seconds of the oldest counting finding)."""
    if assessment is None:
        return _null("no threat assessment recorded before this evaluation"), [], None
    counting = [f for f in assessment.get("findings", []) if f.get("counts_for_trust") and f.get("reputation") is not None]
    value = assessment.get("reputation")
    if value is None or not counting:
        reason = next((m for m in assessment.get("missing", []) if m.startswith("source reputation")),
                      "no intel that counts for trust")
        return _null(reason), [], None
    stale = any(f.get("stale") for f in counting)
    ages = [f["age_seconds"] for f in counting if f.get("age_seconds") is not None]
    basis = {**assessment.get("reputation_basis", {}), "stale": stale}
    return FactorValue(value=value, basis=basis), (["stale_intel"] if stale else []), (max(ages) if ages else None)


def _entity_matches(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a.get("source_ip") and b.get("source_ip"):
        return a["source_ip"] == b["source_ip"] and a.get("destination_ip") == b.get("destination_ip")
    return (a.get("destination_ip") == b.get("destination_ip") and a.get("destination_ip") is not None
            and a.get("destination_port") == b.get("destination_port"))


def _windows_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    a0, a1, b0, b1 = (_when(a.get("window_start")), _when(a.get("window_end")),
                      _when(b.get("window_start")), _when(b.get("window_end")))
    if None in (a0, a1, b0, b1):
        return a0 is None and b0 is None
    return a0 <= b1 and b0 <= a1  # type: ignore[operator]


def consensus(session: Session, alert: Alert, assessment: dict[str, Any] | None,
              as_of: datetime) -> tuple[FactorValue, list[str]]:
    """Agreeing independent roots / (agreeing + contradicting). Alerts sharing any evidence root are one group."""
    evidence = alert.evidence or {}
    candidates = session.scalars(select(Alert).where(
        Alert.created_at <= as_of, Alert.evidence["data_mode"].astext == str(evidence.get("data_mode")))).all()
    related = [a for a in candidates if a.id == alert.id or (
        _entity_matches(evidence.get("entity") or {}, (a.evidence or {}).get("entity") or {})
        and _windows_overlap(evidence, a.evidence or {}))]
    # Union-find over shared roots: alerts that share an observation form one independent root group.
    parent = {a.id: a.id for a in related}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    owner: dict[str, int] = {}
    for a in related:
        for root in a.evidence_root_ids:
            if root in owner:
                parent[find(a.id)] = find(owner[root])
            else:
                owner[root] = a.id
    groups: dict[int, set[str]] = {}
    for a in related:
        groups.setdefault(find(a.id), set()).add(a.attack_type.value)
    category = alert.attack_type.value
    agreeing = sum(1 for cats in groups.values() if category in cats)
    contradicting = sum(1 for cats in groups.values() if category not in cats)

    intel_contradictions = []
    if assessment is not None:
        external = {i["value"] for i in assessment.get("indicators", []) if i.get("type") == "ip" and not i.get("internal")}
        intel_contradictions = sorted({f"intel:{f['provider']}:{f['indicator']}" for f in assessment.get("findings", [])
                                       if f.get("counts_for_trust") and f.get("verdict") == "clean"
                                       and f.get("indicator") in external})
    contradicting += len(intel_contradictions)
    basis = {"agreeing_groups": agreeing, "contradicting_groups": contradicting,
             "related_alerts": sorted(a.id for a in related), "intel_contradictions": intel_contradictions,
             "rule": "alerts sharing any evidence root count as one independent root"}
    flags = ["conflicting_evidence"] if contradicting else []
    if agreeing + contradicting <= 1:
        return _null("only one independent evidence root assessed this entity", **basis), flags
    return FactorValue(value=round(agreeing / (agreeing + contradicting), 6), basis=basis), flags


def evidence_quality(session: Session, alert: Alert, config: TrustConfig, as_of: datetime) -> FactorValue:
    evidence = alert.evidence or {}
    ids = (evidence.get("event_ids") or [])[:MAX_EVENTS_FOR_QUALITY]
    rows = session.execute(select(NetworkEvent.timestamp, NetworkEvent.source_ip, NetworkEvent.destination_ip,
                                  NetworkEvent.destination_port, NetworkEvent.protocol, NetworkEvent.ingestion_job_id)
                           .where(NetworkEvent.id.in_(ids))).all()
    fields = config.evidence_quality.required_fields
    if rows:
        present = [sum(getattr(r, f) is not None for f in fields) / len(fields) for r in rows]
        completeness = sum(present) / len(present)
    else:
        completeness = 0.0
    measurement = evidence.get("measurement") or {}
    if "threshold" in measurement and measurement.get("threshold"):
        observations = min(1.0, float(measurement.get("x", 0)) / float(measurement["threshold"]))
    else:
        observations = min(1.0, float(evidence.get("event_count") or len(rows)) / 1.0)
    job_ids = {r.ingestion_job_id for r in rows if r.ingestion_job_id is not None}
    retained = 0.0
    if job_ids:
        kept = session.scalar(select(func.count()).select_from(IngestionJob).where(
            IngestionJob.id.in_(job_ids), IngestionJob.stored_path.is_not(None),
            or_(IngestionJob.raw_deletion_requested_at.is_(None), IngestionJob.raw_deletion_requested_at > as_of),
            or_(IngestionJob.raw_deleted_at.is_(None), IngestionJob.raw_deleted_at > as_of)))
        retained = 1.0 if kept else 0.0
    w = config.evidence_quality
    value = w.completeness * completeness + w.observations * observations + w.raw_retained * retained
    return FactorValue(value=round(min(1.0, value), 6), basis={
        "completeness": round(completeness, 4), "observations": round(observations, 4), "raw_retained": retained,
        "events_checked": len(rows), "required_fields": list(fields),
        "sub_weights": {"completeness": w.completeness, "observations": w.observations, "raw_retained": w.raw_retained},
        "provisional": True})


def freshness(alert: Alert, config: TrustConfig, intel_age_seconds: float | None, as_of: datetime) -> FactorValue:
    end = _when((alert.evidence or {}).get("window_end"))
    if end is None:
        return _null("the source records have no original event time (collection time is never used)")
    event_age = max(0.0, (as_of - end).total_seconds())
    event_value = math.pow(2.0, -event_age / (config.freshness.event_half_life_hours * 3600))
    basis: dict[str, Any] = {"event_age_seconds": round(event_age, 1), "event_freshness": round(event_value, 6),
                             "event_half_life_hours": config.freshness.event_half_life_hours, "provisional": True}
    value = event_value
    if intel_age_seconds is not None:
        intel_value = math.pow(2.0, -intel_age_seconds / (config.freshness.intel_half_life_hours * 3600))
        basis.update({"intel_age_seconds": intel_age_seconds, "intel_freshness": round(intel_value, 6),
                      "intel_half_life_hours": config.freshness.intel_half_life_hours})
        value = min(value, intel_value)  # the older of the two decides
    basis["used"] = "intel" if value != event_value else "event"
    return FactorValue(value=round(value, 6), basis=basis)


# --- All factors ----------------------------------------------------------------------------


def gather(session: Session, alert: Alert, config: TrustConfig, as_of: datetime) -> tuple[TrustInputs, dict[str, Any]]:
    assessment = latest_assessment(session, alert.id, as_of)
    flags: list[str] = list((alert.evidence or {}).get("flags") or [])
    reliability, f1 = source_reliability(alert, config)
    rep, f2, intel_age = reputation(assessment)
    agree, f3 = consensus(session, alert, assessment, as_of)
    flags += f1 + f2 + f3
    inputs = TrustInputs(factors={
        "source_reliability": reliability,
        "detection_confidence": FactorValue(value=float(alert.detection_confidence),
                                            basis={k: alert.confidence_basis.get(k) for k in
                                                   ("method", "provisional", "r", "calibrated") if k in alert.confidence_basis}),
        "historical_detector_precision": historical_precision(session, alert, config, as_of),
        "source_reputation": rep, "agent_consensus": agree,
        "evidence_quality": evidence_quality(session, alert, config, as_of),
        "information_freshness": freshness(alert, config, intel_age, as_of),
    }, input_flags=sorted(set(flags)))
    context = {"as_of": as_of.isoformat(), "assessment_used": assessment is not None,
               "inputs_digest": hashlib.sha256(inputs.model_dump_json().encode()).hexdigest()}
    return inputs, context
