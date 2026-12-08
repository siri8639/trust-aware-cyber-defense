"""Data retention job (defaults from the Phase 1 privacy section).

| Data                                         | Default | Action                                          |
| raw uploaded files                           | 30 d    | queued for deletion; hash and job row kept      |
| raw_data of normalized events                | 90 d    | raw_data cleared, row kept                      |
| closed/resolved incidents and their records  | 365 d   | deleted unless on legal hold; report files queued |
| alerts not attached to a kept incident       | 365 d   | deleted with their trust and decisions          |
| agent execution records                      | 365 d   | deleted                                         |
| audit log rows (oldest contiguous run)       | 365 d   | archived with a checkpoint, then deleted        |
| expired revoked tokens                       | expiry  | deleted                                         |

Open and investigating incidents are never deleted by age.

File deletion is two-step and durable. Database changes and the queue entries
commit together; files are deleted afterwards. A failed deletion stays
"pending" in pending_file_deletions and is retried on every later run, so a
crash or restart never loses track of a file. A file is marked deleted only
after it is confirmed absent from disk. Paths outside the allowed folders are
marked "refused" and never touched.

Audit archives are crash-safe: the file is written as "<name>.partial", the
checkpoint naming "<name>" commits, and only then is the file renamed. Each run
first finalizes committed .partial files and quarantines orphans left by a
crash (see recover_archive_folder). Audit evidence is never deleted.

Every run, including dry runs and failures, is recorded in retention_runs.
Neo4j and ChromaDB entries are added in Phase 3.8; this job will delete them then.
"""

from __future__ import annotations

import logging
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import delete, exists, func, or_, select, text, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import (
    AgentExecution,
    Alert,
    AuditCheckpoint,
    AuditLog,
    Incident,
    IncidentAlert,
    IngestionJob,
    NetworkEvent,
    PendingFileDeletion,
    Report,
    RetentionRun,
    RevokedToken,
)
from app.models.enums import FileDeletionStatus, IncidentStatus, RetentionRunStatus
from app.services.audit import (
    append_audit,
    chain_anchor,
    partial_path,
    quarantine_file,
    recover_archive_folder,
    write_archive,
)

logger = logging.getLogger("tacd.retention")
DELETABLE_INCIDENT_STATES = (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)


@dataclass
class RetentionReport:
    run_at: str
    dry_run: bool
    raw_files_queued: int = 0
    report_files_queued: int = 0
    files_deleted: int = 0
    files_failed: int = 0
    files_refused: int = 0
    files_still_pending: int = 0
    event_raw_data_cleared: int = 0
    incidents_deleted: int = 0
    alerts_deleted: int = 0
    agent_executions_deleted: int = 0
    audit_rows_archived: int = 0
    audit_archive_file: str | None = None
    audit_checkpoint_id: int | None = None
    revoked_tokens_deleted: int = 0
    archives_finalized: int = 0
    archives_quarantined: int = 0
    archive_files_missing: int = 0
    failures: list[str] = field(default_factory=list)


def _inside(path: Path, folder: Path) -> bool:
    try:
        return path.resolve().is_relative_to(folder.resolve())
    except OSError:
        return False


def _allowed_folder(reason: str, settings: Settings) -> Path:
    return settings.upload_dir if reason == "raw_upload" else settings.log_dir.parent


def _queue(session: Session, settings: Settings, path: str, reason: str, now: datetime,
           job_id: int | None, report: RetentionReport) -> None:
    allowed = _inside(Path(path), _allowed_folder(reason, settings))
    session.add(PendingFileDeletion(
        path=path, reason=reason, ingestion_job_id=job_id, requested_at=now,
        status=FileDeletionStatus.PENDING if allowed else FileDeletionStatus.REFUSED,
        last_error=None if allowed else "path is outside the allowed folder",
    ))
    if not allowed:
        report.files_refused += 1


def _apply_database_rules(session: Session, settings: Settings, now: datetime, report: RetentionReport) -> None:
    # 1. Raw uploads past their retention date: queue the file, keep the job row and hash.
    jobs = session.scalars(
        select(IngestionJob).where(
            IngestionJob.raw_deleted_at.is_(None),
            IngestionJob.raw_deletion_requested_at.is_(None),
            IngestionJob.retention_until < now,
        )
    ).all()
    for job in jobs:
        job.raw_deletion_requested_at = now
        if job.stored_path:
            _queue(session, settings, job.stored_path, "raw_upload", now, job.id, report)
            report.raw_files_queued += 1
        else:
            job.raw_deleted_at = now  # nothing on disk to remove

    # 2. Clear raw event data after its window; keep the normalized row.
    report.event_raw_data_cleared = session.execute(
        update(NetworkEvent)
        .where(NetworkEvent.raw_data.is_not(None),
               NetworkEvent.created_at < now - timedelta(days=settings.retention_event_raw_data_days))
        .values(raw_data=None)
    ).rowcount or 0

    # 3. Old finished incidents. Their report files are queued before the rows cascade away.
    records_cutoff = now - timedelta(days=settings.retention_records_days)
    incident_filter = (
        Incident.created_at < records_cutoff,
        Incident.legal_hold.is_(False),
        Incident.incident_status.in_(DELETABLE_INCIDENT_STATES),
    )
    old_incident_ids = select(Incident.id).where(*incident_filter)
    for path in session.scalars(select(Report.storage_path).where(Report.incident_id.in_(old_incident_ids))).all():
        _queue(session, settings, path, "report", now, None, report)
        report.report_files_queued += 1
    report.incidents_deleted = session.execute(delete(Incident).where(*incident_filter)).rowcount or 0

    # 4. Old alerts no longer attached to any remaining incident.
    attached = or_(exists().where(Incident.alert_id == Alert.id), exists().where(IncidentAlert.alert_id == Alert.id))
    report.alerts_deleted = session.execute(
        delete(Alert).where(Alert.created_at < records_cutoff, ~attached)
    ).rowcount or 0

    # 5. Old agent execution records.
    report.agent_executions_deleted = session.execute(
        delete(AgentExecution).where(AgentExecution.created_at < records_cutoff)
    ).rowcount or 0

    # 6. Expired revoked tokens.
    report.revoked_tokens_deleted = session.execute(
        delete(RevokedToken).where(RevokedToken.expires_at < now)
    ).rowcount or 0


def _archive_audit(session: Session, settings: Settings, now: datetime, report: RetentionReport,
                   dry_run: bool) -> Path | None:
    """Archive the oldest contiguous run of audit rows older than the cutoff.

    Only a prefix of the chain (by id) can be removed without breaking the link
    between the checkpoint and the rows that remain. Returns the .partial file
    written (None when there is nothing to archive or in a dry run).
    """
    cutoff = now - timedelta(days=settings.retention_audit_days)
    first_recent_id = session.scalar(select(func.min(AuditLog.id)).where(AuditLog.timestamp >= cutoff))
    prefix = select(AuditLog).where(AuditLog.timestamp < cutoff).order_by(AuditLog.id)
    if first_recent_id is not None:
        prefix = prefix.where(AuditLog.id < first_recent_id)
    rows = session.scalars(prefix).all()
    if not rows:
        return None
    report.audit_rows_archived = len(rows)
    if dry_run:
        return None

    settings.audit_archive_dir.mkdir(parents=True, exist_ok=True)
    final = settings.audit_archive_dir / f"audit-{now:%Y%m%dT%H%M%S%fZ}-{rows[0].id}-{rows[-1].id}.jsonl"
    partial = partial_path(final)
    archive_sha = write_archive(rows, partial)  # renamed to `final` only after the checkpoint commits
    checkpoint = AuditCheckpoint(
        archive_file=final.name, archive_sha256=archive_sha,
        first_archived_id=rows[0].id, last_archived_id=rows[-1].id, row_count=len(rows),
        first_prev_hash=chain_anchor(session), last_row_hash=rows[-1].row_hash,
    )
    session.add(checkpoint)
    session.flush()
    session.execute(text("SET LOCAL tacd.audit_retention = 'on'"))
    session.execute(delete(AuditLog).where(AuditLog.id.in_([row.id for row in rows])))
    session.execute(text("SET LOCAL tacd.audit_retention = 'off'"))
    report.audit_archive_file = final.name
    report.audit_checkpoint_id = checkpoint.id
    return partial


def process_pending_deletions(session: Session, settings: Settings, now: datetime, report: RetentionReport,
                              only_ids: list[int] | None = None) -> None:
    """Try every pending file deletion (or just `only_ids`), oldest first. Commits after each file."""
    query = select(PendingFileDeletion.id).where(PendingFileDeletion.status == FileDeletionStatus.PENDING)
    if only_ids is not None:
        query = query.where(PendingFileDeletion.id.in_(only_ids))
    pending_ids = session.scalars(query.order_by(PendingFileDeletion.id)).all()
    for pending_id in pending_ids:
        item = session.get(PendingFileDeletion, pending_id)
        if item is None or item.status is not FileDeletionStatus.PENDING:
            continue
        path = Path(item.path)
        item.attempts += 1
        item.last_attempt_at = now
        if not _inside(path, _allowed_folder(item.reason, settings)):
            item.status = FileDeletionStatus.REFUSED
            item.last_error = "path is outside the allowed folder"
            report.files_refused += 1
            session.commit()
            continue
        try:
            path.unlink(missing_ok=True)
            if path.exists():
                raise OSError("file still present after unlink")
        except OSError as error:
            item.last_error = f"{type(error).__name__}"[:200]
            report.files_failed += 1
            report.failures.append(f"{path.name}: {type(error).__name__}")
            logger.warning("could not delete %s (attempt %d): %s", path.name, item.attempts, type(error).__name__)
        else:
            item.status = FileDeletionStatus.DELETED
            item.deleted_at = now
            item.last_error = None
            if item.ingestion_job_id is not None:
                job = session.get(IngestionJob, item.ingestion_job_id)
                if job is not None:
                    job.raw_deleted_at = now
            report.files_deleted += 1
        session.commit()
    report.files_still_pending = session.scalar(
        select(func.count()).select_from(PendingFileDeletion)
        .where(PendingFileDeletion.status == FileDeletionStatus.PENDING)
    ) or 0


def _record_run(session: Session, started: datetime, report: RetentionReport | None,
                status: RetentionRunStatus, triggered_by: str, dry_run: bool, error: str | None) -> None:
    session.add(RetentionRun(
        started_at=started, finished_at=datetime.now(timezone.utc), dry_run=dry_run, status=status,
        triggered_by=triggered_by, report=asdict(report) if report else None, error=error,
    ))
    session.commit()


def run_retention(
    session: Session,
    settings: Settings,
    *,
    now: datetime | None = None,
    dry_run: bool = False,
    triggered_by: str = "cli",
) -> RetentionReport:
    """Apply the retention rules, then work through the file-deletion queue.

    With dry_run, database changes are rolled back, no files are written or
    deleted, and the run is still recorded in retention_runs.
    """
    started = datetime.now(timezone.utc)
    now = (now or started).astimezone(timezone.utc)
    report = RetentionReport(run_at=now.isoformat(), dry_run=dry_run)
    archive_dir = settings.audit_archive_dir
    partial: Path | None = None
    try:
        # 0. Repair the archive folder after any earlier crash (its own transaction).
        recovery = recover_archive_folder(session, archive_dir, dry_run=dry_run, now=now)
        report.archives_finalized = len(recovery.finalized)
        report.archives_quarantined = len(recovery.quarantined)
        report.archive_files_missing = len(recovery.missing)
        report.failures.extend(f"archive recovery: {error}" for error in recovery.errors)
        if not dry_run:
            session.commit()

        if dry_run:
            # A savepoint undoes only this run's changes, never the caller's own pending work.
            savepoint = session.begin_nested()
            _apply_database_rules(session, settings, now, report)
            _archive_audit(session, settings, now, report, dry_run=True)
            savepoint.rollback()
        else:
            _apply_database_rules(session, settings, now, report)
            partial = _archive_audit(session, settings, now, report, dry_run)
            details: dict[str, Any] = {k: v for k, v in asdict(report).items() if k != "failures"}
            append_audit(session, action="retention.run", details=details, now=now)
            session.commit()
            committed_partial, partial = partial, None  # its checkpoint is now committed
            if committed_partial is not None:
                final = committed_partial.with_name(committed_partial.name.removesuffix(".partial"))
                try:
                    os.replace(committed_partial, final)
                except OSError as error:
                    # The next run (or `recover-archives`) finalizes it; verification reports it meanwhile.
                    report.failures.append(f"archive finalization pending: {type(error).__name__}")
                    logger.warning("could not finalize audit archive %s: %s", final.name, type(error).__name__)
            process_pending_deletions(session, settings, now, report)
    except Exception as error:
        session.rollback()
        if partial is not None and partial.exists():
            # The checkpoint was rolled back, so this file is uncommitted. Keep it, out of the way.
            quarantine_file(archive_dir, partial, "retention run failed before its checkpoint committed", now)
        _record_run(session, started, report, RetentionRunStatus.FAILED, triggered_by, dry_run,
                    f"{type(error).__name__}"[:200])
        logger.exception("retention failed")
        raise
    _record_run(session, started, report, RetentionRunStatus.SUCCEEDED, triggered_by, dry_run, None)
    logger.info("retention finished: %s", {k: v for k, v in asdict(report).items() if k != "failures"})
    return report
