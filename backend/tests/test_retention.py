"""Retention job: rules, durable file deletion, audit checkpoints and archive verification, run history."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.models import (
    AgentExecution,
    Alert,
    AuditCheckpoint,
    AuditLog,
    Incident,
    IngestionJob,
    NetworkEvent,
    PendingFileDeletion,
    RetentionRun,
    RevokedToken,
    User,
)
from app.models.enums import (
    AgentStatus,
    AttackCategory,
    DataMode,
    DetectionMethod,
    FileDeletionStatus,
    IncidentStatus,
    RetentionRunStatus,
    Severity,
    SourceType,
    UserRole,
)
from app.services import retention as retention_module
from app.services.audit import GENESIS_HASH, append_audit, verify_archives, verify_chain
from app.services.retention import run_retention

NOW = datetime(2027, 6, 1, 12, 0, tzinfo=timezone.utc)
OLD = NOW - timedelta(days=400)
SettingsFactory = Callable[..., Settings]


def _alert(db: Session, created: datetime) -> Alert:
    alert = Alert(
        attack_type=AttackCategory.PORT_SCAN, severity=Severity.LOW, severity_basis={}, detection_confidence=Decimal("0.75"),
        confidence_basis={}, detection_source="test", detection_method=DetectionMethod.RULE, detector_id="rule.port_scan",
        detector_version="1", evidence={}, evidence_root_ids=["r1"],
    )
    db.add(alert)
    db.flush()
    db.execute(update(Alert).where(Alert.id == alert.id).values(created_at=created))
    return alert


def _incident(db: Session, alert: Alert, created: datetime, status: IncidentStatus, hold: bool = False) -> Incident:
    incident = Incident(alert_id=alert.id, incident_name="test", attack_type=alert.attack_type,
                        severity=alert.severity, incident_status=status, legal_hold=hold)
    db.add(incident)
    db.flush()
    db.execute(update(Incident).where(Incident.id == incident.id).values(created_at=created))
    return incident


def _job(db: Session, path: Path | str | None) -> IngestionJob:
    job = IngestionJob(source_type=SourceType.PCAP, stored_path=str(path) if path else None, size_bytes=4,
                       data_mode=DataMode.UPLOADED, retention_until=NOW - timedelta(days=1))
    db.add(job)
    db.flush()
    return job


def _seed(db: Session, settings: Settings) -> dict[str, object]:
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    inside = settings.upload_dir / "old.pcap"
    inside.write_bytes(b"pcap")
    outside = settings.log_dir.parent / "outside.pcap"
    outside.write_bytes(b"keep me")
    inside_job, outside_job = _job(db, inside), _job(db, outside)

    event = NetworkEvent(event_hash="e" * 64, original_time_present=True, collected_at=OLD, event_type="conn",
                         source_name="test", data_mode=DataMode.UPLOADED, raw_data={"payload": "x"})
    db.add(event)
    db.flush()
    db.execute(update(NetworkEvent).where(NetworkEvent.id == event.id).values(created_at=OLD))

    closed = _incident(db, _alert(db, OLD), OLD, IncidentStatus.CLOSED)
    held = _incident(db, _alert(db, OLD), OLD, IncidentStatus.CLOSED, hold=True)
    open_case = _incident(db, _alert(db, OLD), OLD, IncidentStatus.INVESTIGATING)
    orphan = _alert(db, OLD)
    recent = _alert(db, NOW - timedelta(days=10))

    db.add(AgentExecution(execution_id="00000000-0000-0000-0000-000000000001", agent_name="collector",
                          agent_version="1", status=AgentStatus.SUCCEEDED))
    db.flush()
    db.execute(update(AgentExecution).values(created_at=OLD))
    user = User(username="tok", email="tok@example.test", password_hash="x", role=UserRole.VIEWER)
    db.add(user)
    db.flush()
    db.add(RevokedToken(jti="j" * 36, user_id=user.id, expires_at=NOW - timedelta(hours=1)))
    for i in range(2):
        append_audit(db, action=f"old.{i}", now=OLD)
    append_audit(db, action="recent", now=NOW - timedelta(days=1))
    db.flush()
    return {"inside": inside, "outside": outside, "inside_job": inside_job, "outside_job": outside_job,
            "event": event, "closed": closed, "held": held, "open": open_case, "orphan": orphan, "recent": recent}


def _count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_dry_run_changes_nothing_but_is_recorded(make_settings: SettingsFactory, db_session: Session) -> None:
    settings = make_settings()
    seeded = _seed(db_session, settings)
    db_session.commit()
    report = run_retention(db_session, settings, now=NOW, dry_run=True, triggered_by="test")
    assert report.dry_run and report.incidents_deleted == 1 and report.audit_rows_archived == 2
    assert report.raw_files_queued == 2
    assert _count(db_session, Incident) == 3 and _count(db_session, AuditLog) == 3
    assert _count(db_session, PendingFileDeletion) == 0 and _count(db_session, AuditCheckpoint) == 0
    assert Path(seeded["inside"]).exists()
    assert not settings.audit_archive_dir.exists()
    run = db_session.scalars(select(RetentionRun)).one()
    assert run.dry_run and run.status is RetentionRunStatus.SUCCEEDED and run.triggered_by == "test"


def test_retention_applies_rules(make_settings: SettingsFactory, db_session: Session) -> None:
    settings = make_settings()
    seeded = _seed(db_session, settings)
    db_session.commit()
    report = run_retention(db_session, settings, now=NOW, triggered_by="test")
    db_session.expire_all()

    # Files: the inside file is gone and confirmed; the outside one is refused and untouched.
    assert report.raw_files_queued == 2 and report.files_deleted == 1 and report.files_refused == 1
    assert not Path(seeded["inside"]).exists() and Path(seeded["outside"]).exists()
    assert db_session.get(IngestionJob, seeded["inside_job"].id).raw_deleted_at == NOW
    assert db_session.get(IngestionJob, seeded["outside_job"].id).raw_deleted_at is None
    statuses = dict(db_session.execute(select(PendingFileDeletion.path, PendingFileDeletion.status)).all())
    assert statuses == {str(seeded["inside"]): FileDeletionStatus.DELETED,
                        str(seeded["outside"]): FileDeletionStatus.REFUSED}

    assert report.event_raw_data_cleared == 1
    assert db_session.get(NetworkEvent, seeded["event"].id).raw_data is None
    assert set(db_session.scalars(select(Incident.id))) == {seeded["held"].id, seeded["open"].id}
    assert report.alerts_deleted == 2
    assert db_session.get(Alert, seeded["orphan"].id) is None
    assert db_session.get(Alert, seeded["recent"].id) is not None
    assert report.agent_executions_deleted == 1 and report.revoked_tokens_deleted == 1

    # Audit: archived with a checkpoint that links the archive to the remaining chain.
    checkpoint = db_session.scalars(select(AuditCheckpoint)).one()
    assert checkpoint.row_count == 2 and checkpoint.first_prev_hash == GENESIS_HASH
    remaining = list(db_session.scalars(select(AuditLog).order_by(AuditLog.id)))
    assert [row.action for row in remaining] == ["recent", "retention.run"]
    assert remaining[0].prev_hash == checkpoint.last_row_hash
    assert verify_chain(db_session).ok
    assert verify_archives(db_session, settings.audit_archive_dir).ok
    # Numeric details are not mistaken for secrets by the audit redaction.
    assert remaining[1].details["revoked_tokens_deleted"] == 1

    run = db_session.scalars(select(RetentionRun)).one()
    assert run.status is RetentionRunStatus.SUCCEEDED and run.report["files_deleted"] == 1


def test_archive_tampering_and_loss_are_detected(make_settings: SettingsFactory, db_session: Session) -> None:
    settings = make_settings()
    _seed(db_session, settings)
    db_session.commit()
    report = run_retention(db_session, settings, now=NOW, triggered_by="test")
    archive = settings.audit_archive_dir / report.audit_archive_file
    original = archive.read_text(encoding="utf-8")

    first = json.loads(original.splitlines()[0])
    first["details"] = {"forged": True}
    archive.write_text(json.dumps(first) + "\n" + "\n".join(original.splitlines()[1:]) + "\n", encoding="utf-8")
    result = verify_archives(db_session, settings.audit_archive_dir)
    assert not result.ok and result.results[0].reason == "archive file hash does not match the checkpoint"

    archive.unlink()
    result = verify_archives(db_session, settings.audit_archive_dir)
    assert not result.ok and result.results[0].reason == "archive file is missing"

    archive.write_text(original, encoding="utf-8")
    assert verify_archives(db_session, settings.audit_archive_dir).ok


def test_successive_archives_chain_together(make_settings: SettingsFactory, db_session: Session) -> None:
    settings = make_settings()
    for i in range(3):
        append_audit(db_session, action=f"first.{i}", now=OLD)
    db_session.commit()
    run_retention(db_session, settings, now=NOW, triggered_by="test")  # archives first.*; leaves retention.run

    later = NOW + timedelta(days=400)
    for i in range(2):
        append_audit(db_session, action=f"second.{i}", now=later - timedelta(days=1))
    db_session.commit()
    run_retention(db_session, settings, now=later, triggered_by="test")

    checkpoints = list(db_session.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.id)))
    assert len(checkpoints) == 2
    assert checkpoints[1].first_prev_hash == checkpoints[0].last_row_hash
    result = verify_archives(db_session, settings.audit_archive_dir)
    assert result.ok and result.checkpoints_checked == 2
    assert verify_chain(db_session).ok


def test_chain_continues_when_every_row_was_archived(make_settings: SettingsFactory, db_session: Session) -> None:
    settings = make_settings()
    append_audit(db_session, action="only.old", now=OLD)
    db_session.commit()
    # Archive with no recent rows at all, then append: the new row links to the checkpoint.
    run_retention(db_session, settings, now=NOW, triggered_by="test")
    checkpoint = db_session.scalars(select(AuditCheckpoint)).one()
    oldest_remaining = db_session.scalars(select(AuditLog).order_by(AuditLog.id)).first()
    assert oldest_remaining.prev_hash == checkpoint.last_row_hash
    assert verify_chain(db_session).ok


def test_failed_deletion_is_retried_after_restart(make_settings: SettingsFactory, scratch_database: Callable[..., Engine]) -> None:
    """Separate sessions with real commits stand in for two runs of the application."""
    settings = make_settings()
    factory = sessionmaker(bind=scratch_database(), expire_on_commit=False)
    target = settings.upload_dir / "stuck.pcap"
    target.mkdir(parents=True)  # a directory cannot be unlinked, so the first attempt fails
    (target / "inner").write_bytes(b"x")

    with factory() as first_run:
        job_id = _job(first_run, target).id
        first_run.commit()
        report = run_retention(first_run, settings, now=NOW, triggered_by="test")
        assert report.files_failed == 1 and report.files_still_pending == 1
        assert first_run.get(IngestionJob, job_id).raw_deleted_at is None

    # "Restart": the problem is fixed and a new process runs retention again.
    (target / "inner").unlink()
    target.rmdir()
    target.write_bytes(b"pcap")
    with factory() as second_run:
        report = run_retention(second_run, settings, now=NOW + timedelta(days=1), triggered_by="test")
        assert report.raw_files_queued == 0  # not queued twice
        assert report.files_deleted == 1 and report.files_still_pending == 0
        item = second_run.scalars(select(PendingFileDeletion)).one()
        assert item.status is FileDeletionStatus.DELETED and item.attempts == 2
        assert second_run.get(IngestionJob, job_id).raw_deleted_at is not None
        assert not target.exists()
        assert [r.status for r in second_run.scalars(select(RetentionRun).order_by(RetentionRun.id))] == [
            RetentionRunStatus.SUCCEEDED, RetentionRunStatus.SUCCEEDED]


def test_failed_run_is_recorded_and_quarantines_its_archive(
    make_settings: SettingsFactory, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings()
    append_audit(db_session, action="old", now=OLD)
    db_session.commit()

    def explode(*_: object, **__: object) -> None:
        raise RuntimeError("simulated failure after archiving")

    monkeypatch.setattr(retention_module, "append_audit", explode)
    with pytest.raises(RuntimeError):
        run_retention(db_session, settings, now=NOW, triggered_by="test")
    run = db_session.scalars(select(RetentionRun)).one()
    assert run.status is RetentionRunStatus.FAILED and run.error == "RuntimeError"
    assert _count(db_session, AuditCheckpoint) == 0 and _count(db_session, AuditLog) == 1
    # The uncommitted archive is kept as evidence, but moved out of the archive folder's top level.
    assert not any(p.is_file() for p in settings.audit_archive_dir.iterdir())
    quarantined = list((settings.audit_archive_dir / "quarantine").glob("*.jsonl.partial"))
    assert len(quarantined) == 1
    sidecar = json.loads(quarantined[0].with_name(quarantined[0].name + ".reason.json").read_text())
    assert sidecar["reason"] == "retention run failed before its checkpoint committed"
