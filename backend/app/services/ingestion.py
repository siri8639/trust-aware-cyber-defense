"""Upload storage and ingestion jobs (design: "Handling uploaded evidence" and "Upload and processing limits").

Flow for one upload:
  1. check_upload_rate   - per-user limit, counted from ingestion_jobs in the database
                           (so it holds across restarts and processes).
  2. receive_stream      - streams the body to UPLOAD_DIR/incoming/<uuid>.part with a hard
                           size limit, hashing as it goes. Nothing is parsed here.
  3. register_upload     - extension and content checks, then moves the file to
                           UPLOAD_DIR/raw/<uuid><ext> and creates the job (retention date
                           = now + RETENTION_RAW_UPLOAD_DAYS). A refused upload is still
                           recorded as a failed job (hash, size, reason) and audited.
  4. IngestionRunner     - runs jobs on a pool of MAX_CONCURRENT_INGESTION_JOBS threads;
                           each job calls the Log Collection Agent, which parses in a
                           separate limited process.
The stored file name is always server-generated; the user's file name is display-only.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import AsyncIterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.agents.collector_agent import CollectionRequest, LogCollectionAgent
from app.collection.file_checks import FileCheckError, check_content, check_extension, display_name
from app.config import Settings
from app.core.errors import AppError
from app.models import IngestionJob, PendingFileDeletion
from app.models.enums import DataMode, FileDeletionStatus, JobStatus, SourceType
from app.schemas.messages import AgentMessage
from app.services.audit import append_audit

logger = logging.getLogger("tacd.ingestion")
CHUNK = 1024 * 1024
UPLOAD_MODES = (DataMode.UPLOADED, DataMode.HISTORICAL, DataMode.DEMO)  # "live" is for live capture only
INTERRUPTED = "interrupted: the server stopped before this job finished; reprocess it to try again"


@dataclass(frozen=True)
class ReceivedFile:
    path: Path
    size: int
    sha256: str


def incoming_dir(settings: Settings) -> Path:
    return settings.upload_dir / "incoming"


def raw_dir(settings: Settings) -> Path:
    return settings.upload_dir / "raw"


def max_upload_bytes(settings: Settings, source_type: SourceType) -> int:
    mb = settings.max_pcap_upload_mb if source_type is SourceType.PCAP else settings.max_log_upload_mb
    return mb * 1024 * 1024


def check_data_mode(data_mode: DataMode) -> None:
    if data_mode not in UPLOAD_MODES:
        raise AppError(422, "invalid_data_mode",
                       f"uploads must be labelled one of: {', '.join(m.value for m in UPLOAD_MODES)}")


def check_upload_rate(session: Session, settings: Settings, user_id: int, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    recent = session.scalar(select(func.count()).select_from(IngestionJob).where(
        IngestionJob.uploaded_by == user_id, IngestionJob.created_at > now - timedelta(hours=1))) or 0
    if recent >= settings.uploads_per_user_per_hour:
        raise AppError(429, "upload_rate_limited",
                       f"upload limit reached ({settings.uploads_per_user_per_hour} per hour); try again later")


async def receive_stream(stream: AsyncIterator[bytes], settings: Settings, max_bytes: int) -> ReceivedFile:
    """Write the body to a private .part file. Raises 413 (and removes the partial file) past max_bytes."""
    folder = incoming_dir(settings)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{uuid.uuid4().hex}.part"
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("xb") as handle:
            async for chunk in stream:
                size += len(chunk)
                if size > max_bytes:
                    raise AppError(413, "upload_too_large",
                                   f"the upload is larger than the {max_bytes // (1024 * 1024)} MB limit")
                digest.update(chunk)
                handle.write(chunk)
    except BaseException:
        path.unlink(missing_ok=True)  # an unfinished upload never became evidence
        raise
    if size == 0:
        path.unlink(missing_ok=True)
        raise AppError(400, "empty_upload", "the upload is empty")
    return ReceivedFile(path=path, size=size, sha256=digest.hexdigest())


def record_refused_upload(session: Session, settings: Settings, *, user_id: int, source_type: SourceType,
                          data_mode: DataMode, filename: str | None, size: int, sha256: str | None,
                          reason: str) -> IngestionJob:
    """A refused upload is kept as a failed job (no file), so it is audited and counts toward the rate limit."""
    now = datetime.now(timezone.utc)
    job = IngestionJob(source_type=source_type, original_filename=display_name(filename), stored_path=None,
                       file_sha256=sha256, size_bytes=size, status=JobStatus.FAILED, error_message=reason[:500],
                       data_mode=data_mode, uploaded_by=user_id, completed_at=now, retention_until=None,
                       raw_deleted_at=now)
    session.add(job)
    session.flush()
    append_audit(session, action="events.upload_refused", user_id=user_id, entity_type="ingestion_job",
                 entity_id=job.id, details={"source_type": source_type.value, "size_bytes": size,
                                            "sha256": sha256, "reason": reason[:200]})
    return job


def register_upload(session: Session, settings: Settings, *, received: ReceivedFile, user_id: int,
                    source_type: SourceType, data_mode: DataMode, filename: str | None) -> IngestionJob:
    """Check the received file and turn it into a pending job. The caller commits."""
    try:
        suffix = check_extension(source_type, filename)
        check_content(received.path, source_type)
    except FileCheckError as error:
        received.path.unlink(missing_ok=True)  # refused before it became evidence; its hash is recorded
        record_refused_upload(session, settings, user_id=user_id, source_type=source_type, data_mode=data_mode,
                              filename=filename, size=received.size, sha256=received.sha256, reason=str(error))
        session.commit()
        raise AppError(422, "file_refused", str(error)) from None

    folder = raw_dir(settings)
    folder.mkdir(parents=True, exist_ok=True)
    final = folder / f"{uuid.uuid4().hex}{suffix}"
    received.path.replace(final)
    now = datetime.now(timezone.utc)
    job = IngestionJob(source_type=source_type, original_filename=display_name(filename), stored_path=str(final),
                       file_sha256=received.sha256, size_bytes=received.size, status=JobStatus.PENDING,
                       data_mode=data_mode, uploaded_by=user_id,
                       retention_until=now + timedelta(days=settings.retention_raw_upload_days))
    session.add(job)
    session.flush()
    append_audit(session, action="events.upload", user_id=user_id, entity_type="ingestion_job", entity_id=job.id,
                 details={"source_type": source_type.value, "data_mode": data_mode.value,
                          "size_bytes": received.size, "sha256": received.sha256})
    return job


def process_job(session_factory: sessionmaker[Session], settings: Settings, job_id: int,
                max_events: int | None = None) -> AgentMessage:
    """Run the Log Collection Agent for one job in its own session and record the outcome."""
    session = session_factory()
    try:
        claimed = session.execute(update(IngestionJob)
                                  .where(IngestionJob.id == job_id, IngestionJob.status == JobStatus.PENDING)
                                  .values(status=JobStatus.PROCESSING, error_message=None)).rowcount
        session.commit()
        if not claimed:
            raise AppError(409, "job_not_pending", "the job is not waiting to be processed")
        agent = LogCollectionAgent(settings)
        message = agent.execute(CollectionRequest(job_id=job_id, max_events=max_events), session,
                                input_reference=f"ingestion_job:{job_id}")
        job = session.get(IngestionJob, job_id)
        if job is None:  # deleted while running; nothing left to update
            raise AppError(404, "job_not_found", "ingestion job not found")
        job.completed_at = datetime.now(timezone.utc)
        if message.status == "succeeded":
            job.status = JobStatus.COMPLETED
        else:
            job.status = JobStatus.FAILED
            job.accepted_count = job.rejected_count = 0
            job.error_message = message.error
        append_audit(session, action="events.ingested" if message.status == "succeeded" else "events.ingest_failed",
                     entity_type="ingestion_job", entity_id=job_id,
                     details={"accepted": job.accepted_count, "rejected": job.rejected_count,
                              "execution_id": str(message.execution_id), "error": message.error})
        session.commit()
        return message
    except Exception:
        session.rollback()
        _mark_failed(session, job_id, "processing error")
        raise
    finally:
        session.close()


def _mark_failed(session: Session, job_id: int, reason: str) -> None:
    try:
        session.execute(update(IngestionJob).where(IngestionJob.id == job_id,
                                                   IngestionJob.status == JobStatus.PROCESSING)
                        .values(status=JobStatus.FAILED, error_message=reason,
                                completed_at=datetime.now(timezone.utc)))
        session.commit()
    except Exception:  # noqa: BLE001 - the database itself may be down; startup recovery handles it
        session.rollback()
        logger.exception("could not mark job %s failed", job_id)


def mark_interrupted_jobs(session: Session) -> int:
    """At startup: jobs left pending or processing by a stopped server are marked failed (and can be reprocessed)."""
    count = session.execute(update(IngestionJob)
                            .where(IngestionJob.status.in_([JobStatus.PENDING, JobStatus.PROCESSING]))
                            .values(status=JobStatus.FAILED, error_message=INTERRUPTED,
                                    completed_at=datetime.now(timezone.utc))).rowcount
    session.commit()
    return count


def prepare_reprocess(session: Session, job: IngestionJob, user_id: int) -> None:
    """Only failed jobs whose raw file still exists can be run again (a failed run stored no events)."""
    if job.status is not JobStatus.FAILED:
        raise AppError(409, "job_not_failed", "only failed jobs can be reprocessed")
    if not job.stored_path or job.raw_deleted_at is not None or job.raw_deletion_requested_at is not None \
            or not Path(job.stored_path).is_file():
        raise AppError(409, "raw_file_unavailable", "the raw file of this job is no longer available")
    job.status = JobStatus.PENDING
    job.error_message = None
    job.completed_at = None
    job.accepted_count = job.rejected_count = 0
    append_audit(session, action="events.reprocess", user_id=user_id, entity_type="ingestion_job", entity_id=job.id)


def request_raw_deletion(session: Session, settings: Settings, job: IngestionJob, user_id: int) -> PendingFileDeletion:
    """Admin early delete: queue the raw file on the same durable queue the retention job uses.

    The job row, its hash and its normalized events are kept. The retention run (or
    `python -m app.cli retention`) performs the deletion and retries it if it fails.
    """
    if job.status is JobStatus.PROCESSING:
        raise AppError(409, "job_processing", "wait until the job has finished")
    if not job.stored_path or job.raw_deletion_requested_at is not None or job.raw_deleted_at is not None:
        raise AppError(409, "raw_file_unavailable", "the raw file is already deleted or queued for deletion")
    now = datetime.now(timezone.utc)
    path = Path(job.stored_path)
    inside = path.resolve().is_relative_to(settings.upload_dir.resolve())
    item = PendingFileDeletion(path=str(path), reason="raw_upload", ingestion_job_id=job.id, requested_at=now,
                               status=FileDeletionStatus.PENDING if inside else FileDeletionStatus.REFUSED,
                               last_error=None if inside else "path is outside the allowed folder")
    session.add(item)
    job.raw_deletion_requested_at = now
    append_audit(session, action="events.raw_delete_requested", user_id=user_id, entity_type="ingestion_job",
                 entity_id=job.id, details={"sha256": job.file_sha256})
    return item


class IngestionRunner:
    """A bounded pool: at most MAX_CONCURRENT_INGESTION_JOBS jobs run at once; the rest wait in order.

    Single-process only, like the login limiter: run one API worker process.
    """

    def __init__(self, settings: Settings, session_factory: sessionmaker[Session]) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.pool = ThreadPoolExecutor(max_workers=settings.max_concurrent_ingestion_jobs,
                                       thread_name_prefix="ingestion")

    def submit(self, job_id: int, max_events: int | None = None) -> Future[AgentMessage]:
        future = self.pool.submit(process_job, self.session_factory, self.settings, job_id, max_events)
        future.add_done_callback(lambda f: f.exception() and logger.error(
            "ingestion job %s failed: %s", job_id, type(f.exception()).__name__))
        return future

    def shutdown(self) -> None:
        # Queued jobs stay pending and are marked interrupted at the next start.
        self.pool.shutdown(wait=False, cancel_futures=True)
