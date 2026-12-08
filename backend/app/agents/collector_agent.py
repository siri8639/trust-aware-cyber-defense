"""Agent 1: Log Collection (design: "Agents", row 1).

Input: an ingestion job whose file is already stored and checked.
Output: the job's NormalizedEvents stored in network_events, plus accepted and
rejected counts with reasons. Bad records are rejected with a reason; nothing is
invented (an event without an original time keeps timestamp = null).

Steps:
  1. Parse the stored file in the isolated worker (app.collection.worker).
  2. Re-validate every event the worker wrote: worker output is untrusted too.
  3. Insert in batches with ON CONFLICT (event_hash) DO NOTHING. Events already
     stored (from this file or an earlier upload) count as rejected "duplicate event".
All inserts run in a savepoint, so a failed run leaves no partial events behind.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.collection.worker import MAX_REJECTION_SAMPLES, WorkerLimits, run_parser
from app.config import Settings
from app.models import IngestionJob, NetworkEvent
from app.schemas.events import NormalizedEvent

INSERT_BATCH = 1000
DUPLICATE = "duplicate event"


class CollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: int = Field(ge=1)
    max_events: int | None = Field(default=None, ge=1)  # lower cap for one request (JSON submissions)


class CollectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: int
    file_sha256: str | None
    accepted: int = Field(ge=0)
    rejected: int = Field(ge=0)
    duplicates: int = Field(ge=0)
    skipped: int = Field(ge=0)
    truncated: bool
    rejected_reasons: dict[str, int]
    skipped_reasons: dict[str, int]
    rejection_samples: list[tuple[int, str]]  # (record offset, reason); at most 100, never record content
    first_event_id: int | None
    last_event_id: int | None
    parse_seconds: float | None


class LogCollectionAgent(BaseAgent[CollectionRequest, CollectionResult]):
    name: ClassVar[str] = "log_collection"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = CollectionRequest
    output_model: ClassVar[type[BaseModel]] = CollectionResult

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings

    def evidence_refs(self, data: CollectionRequest, output: CollectionResult | None) -> list[str]:
        refs = [f"ingestion_job:{data.job_id}"]
        if output is not None and output.file_sha256:
            refs.append(f"sha256:{output.file_sha256}")
        return refs

    def limits(self, max_events: int | None) -> WorkerLimits:
        s = self.settings
        return WorkerLimits(cpu_seconds=s.parser_cpu_seconds, memory_mb=s.parser_memory_mb,
                            wall_seconds=float(s.parser_cpu_seconds * 2),
                            max_events=min(max_events or s.max_events_per_job, s.max_events_per_job),
                            pcap_idle_seconds=float(s.pcap_flow_idle_seconds),
                            pcap_max_open_flows=s.pcap_max_open_flows)

    def run(self, data: CollectionRequest, session: Session, execution_id: uuid.UUID) -> CollectionResult:
        job = session.get(IngestionJob, data.job_id)
        if job is None:
            raise AgentError(f"ingestion job {data.job_id} does not exist")
        if not job.stored_path or job.raw_deleted_at is not None:
            raise AgentError("the job's raw file is no longer available")
        path = Path(job.stored_path)
        if not path.is_file():
            raise AgentError("the job's raw file is missing from storage")

        work_dir = self.settings.upload_dir / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        output_path = work_dir / f"{execution_id}.jsonl"
        try:
            result = run_parser(job.source_type.value, path, output_path, job.original_filename or path.name,
                                self.limits(data.max_events))
            if result.status != "ok":
                raise AgentError(result.message or result.status)
            with session.begin_nested():  # all or nothing for this job's events
                return self._store(session, job, output_path, result.summary)
        finally:
            output_path.unlink(missing_ok=True)  # derived scratch file, not evidence

    def _store(self, session: Session, job: IngestionJob, output_path: Path,
               summary: dict[str, Any]) -> CollectionResult:
        collected_at = datetime.now(timezone.utc)
        rejected_reasons: Counter[str] = Counter(summary.get("rejected_reasons", {}))
        rejected = int(summary.get("rejected", 0))
        samples: list[tuple[int, str]] = []
        inserted_ids: list[int] = []
        duplicates = 0
        batch: list[dict[str, Any]] = []

        def flush() -> None:
            nonlocal duplicates
            if not batch:
                return
            statement = (pg_insert(NetworkEvent).values(batch)
                         .on_conflict_do_nothing(index_elements=["event_hash"]).returning(NetworkEvent.id))
            ids = list(session.scalars(statement))
            inserted_ids.extend(ids)
            duplicates += len(batch) - len(ids)
            batch.clear()

        with output_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                item = json.loads(line)
                if "r" in item:
                    offset, reason = item["r"]
                    samples.append((int(offset), str(reason)[:200]))
                    continue
                if "e" not in item:
                    continue
                try:
                    event = NormalizedEvent.model_validate(item["e"])
                except ValidationError:
                    rejected += 1
                    rejected_reasons["failed re-validation"] += 1
                    continue
                batch.append(_row(event, job, collected_at))
                if len(batch) >= INSERT_BATCH:
                    flush()
        flush()

        if duplicates:
            rejected += duplicates
            rejected_reasons[DUPLICATE] += duplicates
        accepted = len(inserted_ids)
        if accepted == 0 and rejected == 0:
            raise AgentError("the file contained no events")
        job.accepted_count = accepted
        job.rejected_count = rejected
        return CollectionResult(
            job_id=job.id, file_sha256=job.file_sha256, accepted=accepted, rejected=rejected, duplicates=duplicates,
            skipped=int(summary.get("skipped", 0)), truncated=bool(summary.get("truncated", False)),
            rejected_reasons=dict(rejected_reasons.most_common(20)),
            skipped_reasons=dict(summary.get("skipped_reasons", {})),
            rejection_samples=samples[:MAX_REJECTION_SAMPLES],
            first_event_id=min(inserted_ids) if inserted_ids else None,
            last_event_id=max(inserted_ids) if inserted_ids else None,
            parse_seconds=summary.get("parse_seconds"))


def _row(event: NormalizedEvent, job: IngestionJob, collected_at: datetime) -> dict[str, Any]:
    return {
        "ingestion_job_id": job.id, "event_hash": event.event_hash(), "timestamp": event.timestamp,
        "original_time_present": event.original_time_present, "collected_at": collected_at,
        "source_ip": event.source_ip, "destination_ip": event.destination_ip,
        "source_port": event.source_port, "destination_port": event.destination_port,
        "protocol": event.protocol, "event_type": event.event_type, "source_name": event.source_name,
        "data_mode": job.data_mode, "record_offset": event.record_offset,
        "event_metadata": event.metadata, "raw_data": event.raw, "redacted": event.redacted,
    }


__all__ = ["CollectionRequest", "CollectionResult", "LogCollectionAgent"]
