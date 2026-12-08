"""Agent 2: Threat Detection (design: "Agents", row 2).

Input: one data mode plus ingestion jobs and/or a time range. Events of different
data modes are never mixed in one run, so demo traffic cannot produce an alert about
real traffic. Output: Alert[] stored in `alerts`, their evidence roots in
`evidence_items`, and a status per detector.

Failure handling (design: "No alert is produced. Detector errors are logged and
shown, never treated as clean"): every detector runs on its own; a failing detector
is reported as failed with its error, the run is marked incomplete, and the other
detectors' alerts are still stored. A detector that cannot run (no ML model yet) is
reported as unavailable, which is also not "clean".

Re-running over the same events does not duplicate alerts: each alert's fingerprint
(detector, sensor, rule version, category, entity, window) is checked first.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import Settings
from app.detection.config import DetectionConfigError, load_detection_config
from app.detection.evidence import evidence_root_id
from app.detection.rules_engine import WINDOWED_DETECTORS, EventRecord, RuleContext, import_suricata_alerts
from app.detection.scoring import parse_networks
from app.ml.inference import detect_ml
from app.ml.registry import ModelLoadError, load_model
from app.models import Alert, EvidenceItem, NetworkEvent
from app.models.enums import AlertStatus, DataMode
from app.schemas.alerts import AlertCandidate

logger = logging.getLogger("tacd.detection")


class DetectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_mode: DataMode
    job_ids: list[int] = Field(default_factory=list, max_length=100)
    since: datetime | None = None
    until: datetime | None = None

    @model_validator(mode="after")
    def _scope(self) -> DetectionRequest:
        if not self.job_ids and not (self.since and self.until):
            raise ValueError("give ingestion job ids, or both 'since' and 'until'")
        for value in (self.since, self.until):
            if value is not None and value.tzinfo is None:
                raise ValueError("times must include a time zone")
        if self.since and self.until and self.since >= self.until:
            raise ValueError("'since' must be earlier than 'until'")
        return self


class DetectorStatus(BaseModel):
    detector: str
    status: str  # ok | failed | unavailable
    alerts: int = 0
    error: str | None = None
    note: str | None = None


class DetectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_mode: DataMode
    complete: bool  # false when any detector failed or was unavailable: the run is not a "clean" result
    events_considered: int
    events_without_time: int
    alert_ids: list[int]
    alerts_created: int
    duplicates_skipped: int
    detectors: list[DetectorStatus]
    rule_file_version: str
    rule_file_sha256: str


class ThreatDetectionAgent(BaseAgent[DetectionRequest, DetectionResult]):
    name: ClassVar[str] = "threat_detection"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = DetectionRequest
    output_model: ClassVar[type[BaseModel]] = DetectionResult

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings

    def evidence_refs(self, data: DetectionRequest, output: DetectionResult | None) -> list[str]:
        return [f"alert:{i}" for i in (output.alert_ids if output else [])][:200]

    def run(self, data: DetectionRequest, session: Session, execution_id: uuid.UUID) -> DetectionResult:
        try:
            config = load_detection_config(Path(self.settings.detection_rules_file)
                                           if self.settings.detection_rules_file else None)
        except DetectionConfigError as error:
            raise AgentError(str(error)) from None
        records = self._load(session, data)
        context = RuleContext(config=config, critical_assets=parse_networks(self.settings.critical_assets))

        def suricata() -> tuple[list[AlertCandidate], str | None]:
            imported = import_suricata_alerts(records, context)
            note = (f"{imported.unmapped_priority} Suricata alert(s) had a priority outside the mapping and were "
                    "not imported" if imported.unmapped_priority else None)
            return imported.alerts, note

        detectors: list[tuple[str, Any]] = [
            (name, lambda d=detector: (d(records, context), None)) for name, detector in WINDOWED_DETECTORS.items()]
        detectors.append(("suricata_import", suricata))
        if self.settings.ml_model_id is not None:
            model_id = self.settings.ml_model_id
            detectors.append(("ml_classifier", lambda: detect_ml(
                records, load_model(session, self.settings.model_dir, model_id), context)))
        candidates: list[AlertCandidate] = []
        statuses = [self._run_one(name, call, candidates) for name, call in detectors]
        if self.settings.ml_model_id is None:
            statuses.append(DetectorStatus(detector="ml_classifier", status="unavailable",
                                           note="no ML model is active: train one, then set ML_MODEL_ID"))

        by_id = {r.id: r for r in records}
        with session.begin_nested():
            alert_ids, duplicates = self._store(session, candidates, data.data_mode, execution_id, by_id)
        return DetectionResult(
            data_mode=data.data_mode, complete=all(s.status == "ok" for s in statuses),
            events_considered=len(records), events_without_time=sum(1 for r in records if r.timestamp is None),
            alert_ids=alert_ids, alerts_created=len(alert_ids), duplicates_skipped=duplicates, detectors=statuses,
            rule_file_version=config.version, rule_file_sha256=config.file_sha256)

    def _run_one(self, name: str, call: Any, sink: list[AlertCandidate]) -> DetectorStatus:
        try:
            found, note = call()
        except ModelLoadError as error:
            logger.error("ML model not loaded: %s", error)
            return DetectorStatus(detector=name, status="failed", error=str(error)[:300])
        except Exception as error:  # noqa: BLE001 - reported as a failed detector, never as "no alerts"
            logger.exception("detector %s failed", name)
            return DetectorStatus(detector=name, status="failed", error=f"{type(error).__name__}")
        sink.extend(found)
        return DetectorStatus(detector=name, status="ok", alerts=len(found), note=note)

    def _load(self, session: Session, data: DetectionRequest) -> list[EventRecord]:
        query = select(NetworkEvent.id, NetworkEvent.event_type, NetworkEvent.source_name, NetworkEvent.timestamp,
                       NetworkEvent.source_ip, NetworkEvent.source_port, NetworkEvent.destination_ip,
                       NetworkEvent.destination_port, NetworkEvent.protocol, NetworkEvent.event_metadata,
                       NetworkEvent.event_hash).where(NetworkEvent.data_mode == data.data_mode)
        if data.job_ids:
            query = query.where(NetworkEvent.ingestion_job_id.in_(data.job_ids))
        if data.since:
            query = query.where(NetworkEvent.timestamp >= data.since)
        if data.until:
            query = query.where(NetworkEvent.timestamp < data.until)
        limit = self.settings.detection_max_events
        rows = session.execute(query.order_by(NetworkEvent.id).limit(limit + 1)).all()
        if len(rows) > limit:
            raise AgentError(f"more than {limit} events in scope; narrow the time range or the job list")
        if not rows:
            raise AgentError("no events of this data mode in the given scope")
        records = []
        for row in rows:
            src = str(row.source_ip) if row.source_ip is not None else None
            dst = str(row.destination_ip) if row.destination_ip is not None else None
            metadata = row.event_metadata or {}
            records.append(EventRecord(
                id=row.id, event_type=row.event_type, source_name=row.source_name, timestamp=row.timestamp,
                source_ip=src, source_port=row.source_port, destination_ip=dst, destination_port=row.destination_port,
                protocol=row.protocol, metadata=metadata, event_hash=row.event_hash,
                root=evidence_root_id(event_type=row.event_type, event_hash=row.event_hash, timestamp=row.timestamp,
                                      source_ip=src, source_port=row.source_port, destination_ip=dst,
                                      destination_port=row.destination_port, protocol=row.protocol,
                                      metadata=metadata)))
        return records

    def _store(self, session: Session, candidates: list[AlertCandidate], data_mode: DataMode,
               execution_id: uuid.UUID, by_id: dict[int, EventRecord]) -> tuple[list[int], int]:
        fingerprints = {c.fingerprint(): c for c in candidates}
        existing = set(session.scalars(select(Alert.evidence["fingerprint"].astext)
                                       .where(Alert.evidence["fingerprint"].astext.in_(list(fingerprints)))))
        alert_ids: list[int] = []
        for fingerprint, candidate in fingerprints.items():
            if fingerprint in existing:
                continue
            alert = Alert(
                event_id=candidate.event_ids[0], execution_id=execution_id, attack_type=candidate.category,
                severity=candidate.severity, severity_basis=candidate.severity_basis,
                detection_confidence=candidate.detection_confidence, confidence_basis=candidate.confidence_basis,
                detection_source=candidate.detection_source, detection_method=candidate.method,
                detector_id=candidate.detector_id, detector_version=candidate.detector_version,
                rule_id=candidate.rule_id, rule_version=candidate.rule_version,
                model_version_id=candidate.model_version_id, evidence_root_ids=candidate.evidence_root_ids,
                status=AlertStatus.NEW,
                evidence={"fingerprint": fingerprint, "data_mode": data_mode.value,
                          "entity": candidate.entity.model_dump(),
                          "window_start": candidate.window_start.isoformat() if candidate.window_start else None,
                          "window_end": candidate.window_end.isoformat() if candidate.window_end else None,
                          "measurement": candidate.measurement, "event_ids": candidate.event_ids,
                          "event_count": candidate.event_count, "evidence_root_count": candidate.evidence_root_count,
                          "flags": candidate.flags})
            session.add(alert)
            session.flush()
            alert_ids.append(alert.id)
            self._store_roots(session, candidate, by_id)
        return alert_ids, len(candidates) - len(alert_ids)

    def _store_roots(self, session: Session, candidate: AlertCandidate, by_id: dict[int, EventRecord]) -> None:
        """One evidence_items row per independent observation (first event seen with that root)."""
        wanted = set(candidate.evidence_root_ids)
        values: dict[str, dict[str, Any]] = {}
        for event_id in candidate.event_ids:
            record = by_id.get(event_id)
            if record is None or record.root not in wanted or record.root in values:
                continue
            values[record.root] = {"evidence_root_id": record.root, "event_id": record.id,
                                   "source_name": record.source_name, "content_hash": record.event_hash,
                                   "description": f"{record.event_type} observation"}
        if values:
            session.execute(pg_insert(EvidenceItem).values(list(values.values()))
                            .on_conflict_do_nothing(index_elements=["evidence_root_id"]))
