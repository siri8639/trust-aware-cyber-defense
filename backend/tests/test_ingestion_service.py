"""Phase 3.2.4: upload storage, ingestion jobs and the Log Collection Agent, against a real database."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.collection import samples
from app.config import Settings
from app.core.errors import AppError
from app.database import build_session_factory
from app.models import AgentExecution, AuditLog, IngestionJob, NetworkEvent, PendingFileDeletion
from app.models.enums import AgentStatus, DataMode, JobStatus, SourceType, UserRole
from app.services import ingestion
from app.services.retention import run_retention
from app.services.users import create_user


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("samples")
    samples.write_all(folder)
    return folder


@pytest.fixture
def env(db_settings: Settings, scratch_database: Callable[..., Engine], tmp_path: Path):  # noqa: ANN201
    engine = scratch_database()
    factory = build_session_factory(engine)
    settings = db_settings.model_copy(update={"upload_dir": tmp_path / "uploads", "uploads_per_user_per_hour": 50})
    with factory() as session:
        user = create_user(session, username="ana", email="ana@example.org", password="Correct-Horse-42!",
                           role=UserRole.ANALYST, audit_action="test.user")
        session.commit()
        user_id = user.id
    return settings, factory, user_id


async def _chunks(data: bytes, size: int = 7000) -> AsyncIterator[bytes]:
    for start in range(0, len(data), size):
        yield data[start:start + size]


def upload(settings: Settings, factory: sessionmaker[Session], user_id: int, data: bytes, source_type: SourceType,
           filename: str, data_mode: DataMode = DataMode.UPLOADED) -> int:
    with factory() as session:
        ingestion.check_upload_rate(session, settings, user_id)
        received = asyncio.run(ingestion.receive_stream(_chunks(data), settings,
                                                        ingestion.max_upload_bytes(settings, source_type)))
        job = ingestion.register_upload(session, settings, received=received, user_id=user_id,
                                        source_type=source_type, data_mode=data_mode, filename=filename)
        session.commit()
        return job.id


def actions(session: Session) -> list[str]:
    return list(session.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def test_pcap_upload_is_stored_parsed_and_recorded(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    data = (sample_dir / "sample_traffic.pcap").read_bytes()
    job_id = upload(settings, factory, user_id, data, SourceType.PCAP, "../../evil name.pcap")
    message = ingestion.process_job(factory, settings, job_id)
    assert message.status == "succeeded", message.error
    assert message.payload["accepted"] == 45 and message.payload["skipped_reasons"] == {"non-IP packet": 1}
    assert f"ingestion_job:{job_id}" in message.evidence_refs

    with factory() as session:
        job = session.get(IngestionJob, job_id)
        assert job is not None and job.status is JobStatus.COMPLETED
        assert (job.accepted_count, job.rejected_count, job.size_bytes) == (45, 0, len(data))
        assert job.original_filename == "evil name.pcap"
        stored = Path(job.stored_path or "")
        assert stored.parent == settings.upload_dir / "raw" and stored.suffix == ".pcap" and "evil" not in stored.name
        assert stored.read_bytes() == data
        assert abs(job.retention_until - (job.created_at + timedelta(days=30))) < timedelta(minutes=1)
        events = session.scalars(select(NetworkEvent).where(NetworkEvent.ingestion_job_id == job_id)
                                 .order_by(NetworkEvent.id)).all()
        assert len(events) == 45 and {e.data_mode for e in events} == {DataMode.UPLOADED}
        assert str(events[0].source_ip) == "10.0.0.5" and events[0].event_metadata["state"] == "established"
        assert events[0].record_offset == 0 and events[0].original_time_present and events[0].raw_data is None
        execution = session.scalars(select(AgentExecution)).one()
        assert (execution.agent_name, execution.status) == ("log_collection", AgentStatus.SUCCEEDED)
        assert execution.input_reference == f"ingestion_job:{job_id}" and execution.input_hash
        assert actions(session)[-2:] == ["events.upload", "events.ingested"]
    assert list((settings.upload_dir / "work").iterdir()) == []  # worker scratch output removed
    assert list((settings.upload_dir / "incoming").iterdir()) == []


def test_every_sample_format_and_duplicates(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    expected = {("conn.log", SourceType.ZEEK): 43, ("ssh.json", SourceType.ZEEK): 12,
                ("eve.json", SourceType.SURICATA): 5, ("events.json", SourceType.JSON): 6}
    for (name, source_type), count in expected.items():
        job_id = upload(settings, factory, user_id, (sample_dir / name).read_bytes(), source_type, name,
                        DataMode.DEMO)
        message = ingestion.process_job(factory, settings, job_id)
        assert (message.status, message.payload["accepted"]) == ("succeeded", count), name

    # The same file again: every event is already stored, so all are rejected as duplicates.
    job_id = upload(settings, factory, user_id, (sample_dir / "conn.log").read_bytes(), SourceType.ZEEK, "conn.log")
    message = ingestion.process_job(factory, settings, job_id)
    assert message.status == "succeeded"
    assert (message.payload["accepted"], message.payload["duplicates"]) == (0, 43)
    assert message.payload["rejected_reasons"] == {"duplicate event": 43}
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(NetworkEvent)) == 66
        assert set(session.scalars(select(NetworkEvent.data_mode).distinct())) == {DataMode.DEMO}


def test_rejections_are_counted_with_reasons(env) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    body = b'{"event_type": "login", "source_ip": "10.0.0.1"}\n{bad\n{"event_type": "x", "source_ip": "1.2.3"}\n'
    job_id = upload(settings, factory, user_id, body, SourceType.JSON, "e.jsonl")
    message = ingestion.process_job(factory, settings, job_id)
    assert message.payload["accepted"] == 1 and message.payload["rejected"] == 2
    assert message.payload["rejection_samples"] == [[49, "line is not valid JSON"],
                                                    [54, "source_ip: is not a valid IP address"]]


def test_refused_and_oversized_uploads(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    with pytest.raises(AppError) as error:
        upload(settings, factory, user_id, b"GIF89a" + b"\x00" * 100, SourceType.PCAP, "x.pcap")
    assert (error.value.status_code, error.value.code) == (422, "file_refused")
    with pytest.raises(AppError) as error:
        upload(settings, factory, user_id, b"{}", SourceType.PCAP, "x.json")
    assert error.value.code == "file_refused"

    small = settings.model_copy(update={"max_log_upload_mb": 1})
    with pytest.raises(AppError) as error:
        upload(small, factory, user_id, b"{" + b" " * (1024 * 1024 + 1) + b"}", SourceType.JSON, "big.json")
    assert error.value.status_code == 413
    assert list((settings.upload_dir / "incoming").iterdir()) == []
    assert not (settings.upload_dir / "raw").exists() or list((settings.upload_dir / "raw").iterdir()) == []

    with factory() as session:
        refused = session.scalars(select(IngestionJob).order_by(IngestionJob.id)).all()
        assert [(j.status, j.stored_path, bool(j.file_sha256)) for j in refused] == [(JobStatus.FAILED, None, True)] * 2
        assert "PCAP" in (refused[0].error_message or "")
        assert actions(session)[-2:] == ["events.upload_refused", "events.upload_refused"]


def test_upload_rate_limit_counts_jobs_in_the_database(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    limited = settings.model_copy(update={"uploads_per_user_per_hour": 2})
    data = (sample_dir / "events.json").read_bytes()
    upload(limited, factory, user_id, data, SourceType.JSON, "a.json")
    with pytest.raises(AppError):
        upload(limited, factory, user_id, b"nope", SourceType.JSON, "b.json")  # refused uploads count too
    with pytest.raises(AppError) as error:
        upload(limited, factory, user_id, data, SourceType.JSON, "c.json")
    assert error.value.status_code == 429
    with factory() as session:  # an hour later the limit has reset
        ingestion.check_upload_rate(session, limited, user_id, now=datetime.now(timezone.utc) + timedelta(hours=1))


def test_failed_run_stores_nothing_and_can_be_reprocessed(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    data = (sample_dir / "sample_traffic.pcap").read_bytes()
    job_id = upload(settings, factory, user_id, data, SourceType.PCAP, "t.pcap")
    with factory() as session:
        stored = Path(session.get(IngestionJob, job_id).stored_path)  # type: ignore[union-attr]
    stored.write_bytes(data[:4])  # damaged after upload: unreadable capture

    message = ingestion.process_job(factory, settings, job_id)
    assert message.status == "failed" and "not a readable PCAP" in (message.error or "")
    with factory() as session:
        job = session.get(IngestionJob, job_id)
        assert job is not None and job.status is JobStatus.FAILED and job.accepted_count == 0
        assert session.scalar(select(func.count()).select_from(NetworkEvent)) == 0
        assert session.scalars(select(AgentExecution.status)).one() is AgentStatus.FAILED
    with pytest.raises(AppError) as error:  # a failed job is not pending: it must be reprocessed explicitly
        ingestion.process_job(factory, settings, job_id)
    assert error.value.code == "job_not_pending"

    stored.write_bytes(data)
    with factory() as session:
        job = session.get(IngestionJob, job_id)
        assert job is not None
        ingestion.prepare_reprocess(session, job, user_id)
        session.commit()
    message = ingestion.process_job(factory, settings, job_id)
    assert message.status == "succeeded" and message.payload["accepted"] == 45
    with factory() as session:
        job = session.get(IngestionJob, job_id)
        assert job is not None
        with pytest.raises(AppError) as error:
            ingestion.prepare_reprocess(session, job, user_id)
        assert error.value.code == "job_not_failed"


def test_partial_insert_is_rolled_back_when_storage_fails(env, sample_dir: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    from app.agents import collector_agent
    settings, factory, user_id = env
    monkeypatch.setattr(collector_agent, "INSERT_BATCH", 10)
    original = collector_agent.NormalizedEvent.model_validate
    calls = {"n": 0}

    def flaky(value):  # noqa: ANN001, ANN202 - fails on the 25th event, after two batches were inserted
        calls["n"] += 1
        if calls["n"] == 25:
            raise RuntimeError("disk full")
        return original(value)

    monkeypatch.setattr(collector_agent.NormalizedEvent, "model_validate", flaky)
    job_id = upload(settings, factory, user_id, (sample_dir / "sample_traffic.pcap").read_bytes(),
                    SourceType.PCAP, "t.pcap")
    message = ingestion.process_job(factory, settings, job_id)
    assert (message.status, message.error) == ("failed", "unexpected RuntimeError")
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(NetworkEvent)) == 0


def test_empty_file_fails_and_event_cap_truncates(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    job_id = upload(settings, factory, user_id, b"[]", SourceType.JSON, "empty.json")
    message = ingestion.process_job(factory, settings, job_id)
    assert (message.status, message.error) == ("failed", "the file contained no events")

    job_id = upload(settings, factory, user_id, (sample_dir / "sample_traffic.pcap").read_bytes(),
                    SourceType.PCAP, "t.pcap")
    message = ingestion.process_job(factory, settings.model_copy(update={"max_events_per_job": 7}), job_id)
    assert message.payload["accepted"] == 7 and message.payload["truncated"] is True


def test_interrupted_jobs_are_marked_failed_at_startup(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    job_id = upload(settings, factory, user_id, (sample_dir / "events.json").read_bytes(), SourceType.JSON, "e.json")
    with factory() as session:
        assert ingestion.mark_interrupted_jobs(session) == 1
        job = session.get(IngestionJob, job_id)
        assert job is not None and job.status is JobStatus.FAILED and job.error_message == ingestion.INTERRUPTED
        ingestion.prepare_reprocess(session, job, user_id)
        session.commit()
    runner = ingestion.IngestionRunner(settings, factory)
    try:
        assert runner.submit(job_id).result(timeout=60).payload["accepted"] == 6
    finally:
        runner.shutdown()


def test_admin_early_delete_uses_the_retention_queue(env, sample_dir: Path) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    job_id = upload(settings, factory, user_id, (sample_dir / "events.json").read_bytes(), SourceType.JSON, "e.json")
    ingestion.process_job(factory, settings, job_id)
    with factory() as session:
        job = session.get(IngestionJob, job_id)
        assert job is not None
        stored = Path(job.stored_path or "")
        ingestion.request_raw_deletion(session, settings, job, user_id)
        session.commit()
        with pytest.raises(AppError):
            ingestion.request_raw_deletion(session, settings, job, user_id)  # already queued
        assert stored.exists()  # nothing is deleted until the retention run processes the queue

        report = run_retention(session, settings, triggered_by="test")
        assert report.files_deleted == 1 and not stored.exists()
        session.expire_all()
        job = session.get(IngestionJob, job_id)
        assert job is not None and job.raw_deleted_at is not None and job.file_sha256  # hash kept
        assert session.scalar(select(func.count()).select_from(NetworkEvent)) == 6  # events kept
        assert session.scalars(select(PendingFileDeletion.status)).one().value == "deleted"
        assert "events.raw_delete_requested" in actions(session)


def test_duplicates_inside_one_file_are_stored_once(env) -> None:  # noqa: ANN001
    settings, factory, user_id = env
    line = b'{"event_type": "auth.failure", "source_ip": "198.51.100.4", "username": "root"}\n'
    job_id = upload(settings, factory, user_id, line * 3 + b'{"event_type": "other"}\n', SourceType.JSON, "d.jsonl")
    message = ingestion.process_job(factory, settings, job_id)
    assert (message.payload["accepted"], message.payload["duplicates"], message.payload["rejected"]) == (2, 2, 2)
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(NetworkEvent)) == 2
        job = session.get(IngestionJob, job_id)
        assert job is not None and (job.accepted_count, job.rejected_count) == (2, 2)
