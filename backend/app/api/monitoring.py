"""Monitoring API (design: API table, "Monitoring /events").

  POST   /events/upload?source_type=&data_mode=&filename=   raw file body (PCAP, Zeek, Suricata, JSON)  Analyst
  POST   /events?data_mode=                                  JSON events, <= 5 MB and 10,000 events      Analyst
  GET    /events                                             list events (filters, pagination)          Viewer
  GET    /events/jobs                                        list ingestion jobs                        Viewer
  GET    /events/jobs/{id}                                   job status and collection result          Viewer
  POST   /events/jobs/{id}/reprocess                         run a failed job again                     Analyst
  GET    /events/jobs/{id}/raw                               download the raw upload (audited)          Analyst
  DELETE /events/jobs/{id}/raw                               delete the raw upload early (audited)      Admin
  GET    /events/{id}                                        one event (raw data for Analyst+)          Viewer

Uploads are sent as the request body (application/octet-stream), not multipart, so the
server can stream them to disk with a hard size limit and never buffer them in memory.
Viewers see internal addresses partly masked and never see raw data.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import ROLE_RANK, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.models import AgentExecution, IngestionJob, NetworkEvent, User
from app.models.enums import DataMode, JobStatus, SourceType, UserRole
from app.schemas.monitoring import (IngestionJobDetail, IngestionJobOut, IngestionJobPage, NetworkEventOut,
                                    NetworkEventPage, SubmissionResult, UploadAccepted)
from app.services import ingestion
from app.services.audit import append_audit
from app.services.retention import RetentionReport, process_pending_deletions

logger = logging.getLogger("tacd.monitoring")
router = APIRouter(prefix="/events", tags=["monitoring"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)
admin = require_role(UserRole.ADMIN)
SUBMISSION_WAIT_SECONDS = 30.0


def _runner(request: Request) -> ingestion.IngestionRunner:
    return request.app.state.ingestion_runner


def _status_url(request: Request, job_id: int) -> str:
    return f"{request.app.state.settings.api_prefix}/events/jobs/{job_id}"


def _declared_length(request: Request) -> int | None:
    value = request.headers.get("content-length")
    try:
        return int(value) if value is not None else None
    except ValueError:
        raise AppError(400, "bad_content_length", "invalid Content-Length header") from None


def _get_job(db: Session, job_id: int) -> IngestionJob:
    job = db.get(IngestionJob, job_id)
    if job is None:
        raise AppError(404, "job_not_found", "ingestion job not found")
    return job


def _job_detail(db: Session, job: IngestionJob) -> IngestionJobDetail:
    execution = db.scalars(select(AgentExecution)
                           .where(AgentExecution.agent_name == "log_collection",
                                  AgentExecution.input_reference == f"ingestion_job:{job.id}")
                           .order_by(AgentExecution.id.desc()).limit(1)).first()
    collection = None
    if execution is not None and execution.output:
        collection = execution.output.get("payload") or None
    return IngestionJobDetail(**IngestionJobOut.from_job(job).model_dump(), collection=collection,
                              execution_id=str(execution.execution_id) if execution else None)


async def _store(request: Request, db: Session, settings: Settings, user: User, *, source_type: SourceType,
                 data_mode: DataMode, filename: str | None, max_bytes: int,
                 body: bytes | None = None) -> IngestionJob:
    """Shared by both upload routes: rate check, streamed storage, file checks, job creation."""
    ingestion.check_data_mode(data_mode)
    await run_in_threadpool(ingestion.check_upload_rate, db, settings, user.id)
    declared = _declared_length(request)
    if declared is not None and declared > max_bytes:
        await run_in_threadpool(_refuse, db, settings, user, source_type, data_mode, filename, declared,
                                "upload larger than the size limit")
        raise AppError(413, "upload_too_large", f"the upload is larger than the {max_bytes // (1024 * 1024)} MB limit")

    async def single_chunk() -> Any:
        yield body or b""

    try:
        received = await ingestion.receive_stream(single_chunk() if body is not None else request.stream(),
                                                  settings, max_bytes)
    except AppError as error:
        if error.status_code == 413:
            await run_in_threadpool(_refuse, db, settings, user, source_type, data_mode, filename, max_bytes,
                                    "upload larger than the size limit")
        raise
    job = await run_in_threadpool(ingestion.register_upload, db, settings, received=received, user_id=user.id,
                                  source_type=source_type, data_mode=data_mode, filename=filename)
    await run_in_threadpool(db.commit)
    return job


def _refuse(db: Session, settings: Settings, user: User, source_type: SourceType, data_mode: DataMode,
            filename: str | None, size: int, reason: str) -> None:
    ingestion.record_refused_upload(db, settings, user_id=user.id, source_type=source_type, data_mode=data_mode,
                                    filename=filename, size=size, sha256=None, reason=reason)
    db.commit()


@router.post("/upload", status_code=202, response_model=UploadAccepted)
async def upload_file(
    request: Request,
    source_type: SourceType = Query(description="pcap, zeek, suricata or json"),
    filename: str = Query(min_length=1, max_length=255, description="original file name (display only)"),
    data_mode: DataMode = Query(default=DataMode.UPLOADED, description="uploaded, historical or demo"),
    run_workflow: bool = Query(default=False, description="run the full multi-agent workflow when parsing finishes"),
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> UploadAccepted:
    job = await _store(request, db, settings, user, source_type=source_type, data_mode=data_mode,
                       filename=filename, max_bytes=ingestion.max_upload_bytes(settings, source_type))
    future = _runner(request).submit(job.id)
    _after_collection(request, future, job.id, data_mode, user.id, run_workflow)
    return UploadAccepted(job=IngestionJobOut.from_job(job), status_url=_status_url(request, job.id))


@router.post("", response_model=SubmissionResult)
async def submit_events(
    request: Request,
    response: Response,
    data_mode: DataMode = Query(default=DataMode.UPLOADED, description="uploaded, historical or demo"),
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> SubmissionResult:
    """JSON array of events or {"events": [...]}. Processed at once; returns 202 if still queued after 30 s."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise AppError(415, "unsupported_media_type", "send the events as application/json")
    max_bytes = settings.max_json_body_mb * 1024 * 1024
    declared = _declared_length(request)
    if declared is not None and declared > max_bytes:
        raise AppError(413, "body_too_large", f"the request is larger than the {settings.max_json_body_mb} MB limit")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > max_bytes:
            raise AppError(413, "body_too_large", f"the request is larger than the {settings.max_json_body_mb} MB limit")
    count = await run_in_threadpool(_count_events, bytes(body))
    if count > settings.max_json_events:
        raise AppError(413, "too_many_events", f"at most {settings.max_json_events} events per request")

    job = await _store(request, db, settings, user, source_type=SourceType.JSON, data_mode=data_mode,
                       filename="submission.json", max_bytes=max_bytes, body=bytes(body))
    future = _runner(request).submit(job.id, max_events=settings.max_json_events)
    finished = True
    try:
        await asyncio.wait_for(asyncio.wrap_future(future), timeout=SUBMISSION_WAIT_SECONDS)
    except TimeoutError:
        finished = False
        response.status_code = 202
    except Exception as error:  # noqa: BLE001 - the job row records the failure; it is reported through the job
        logger.warning("JSON submission job %s failed: %s", job.id, type(error).__name__)
    db.expire_all()
    detail = await run_in_threadpool(_job_detail, db, _get_job(db, job.id))
    return SubmissionResult(job=detail, finished=finished, status_url=_status_url(request, job.id))


def _after_collection(request: Request, future: Any, job_id: int, data_mode: DataMode, user_id: int,
                      run_workflow: bool) -> None:
    """Publish the job's outcome; optionally run the whole workflow on it (upload -> report)."""
    state = request.app.state

    def done(f: Any) -> None:
        message = None if f.exception() else f.result()
        status = message.status if message is not None else "failed"
        publish = getattr(state, "publish_event", None)
        if publish:
            publish({"type": "job_completed", "job_id": job_id, "status": status})
        if run_workflow and status == "succeeded" and hasattr(state, "workflow_factory"):
            state.ingestion_runner.pool.submit(_run_workflow_for_job, state, job_id, data_mode, user_id)

    future.add_done_callback(done)


def _run_workflow_for_job(state: Any, job_id: int, data_mode: DataMode, user_id: int) -> None:
    try:
        summary = state.workflow_factory().run(data_mode, [job_id])
    except Exception as error:  # noqa: BLE001 - reported to listeners and the log; the job itself is stored
        logger.error("workflow after job %s failed: %s", job_id, type(error).__name__)
        if getattr(state, "publish_event", None):
            state.publish_event({"type": "workflow_failed", "job_id": job_id, "error": type(error).__name__})
        return
    with state.session_factory() as session:
        append_audit(session, action="workflow.run", user_id=user_id, entity_type="execution",
                     entity_id=summary["execution_id"], details={"job_ids": [job_id], "trigger": "upload",
                                                                  "alerts": len(summary["alerts"])})
        session.commit()


def _count_events(body: bytes) -> int:
    try:
        document = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AppError(400, "invalid_json", "the request body is not valid JSON") from None
    items = document.get("events") if isinstance(document, dict) else document
    if not isinstance(items, list):
        raise AppError(422, "invalid_events", 'send a JSON array of events or an object with an "events" array')
    if not items:
        raise AppError(422, "invalid_events", "no events in the request")
    return len(items)


@router.get("", response_model=NetworkEventPage)
def list_events(
    job_id: int | None = Query(default=None, ge=1),
    event_type: str | None = Query(default=None, max_length=50),
    source_name: str | None = Query(default=None, max_length=100),
    ip: str | None = Query(default=None, max_length=45, description="source or destination address"),
    protocol: str | None = Query(default=None, max_length=20),
    data_mode: DataMode | None = None,
    since: datetime | None = Query(default=None, description="event time, inclusive (ISO 8601)"),
    until: datetime | None = Query(default=None, description="event time, exclusive (ISO 8601)"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=1_000_000),
    user: User = Depends(viewer),
    db: Session = Depends(get_db),
) -> NetworkEventPage:
    if since and until and since >= until:
        raise AppError(422, "invalid_range", "'since' must be earlier than 'until'.")
    mask = ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST]
    query = select(NetworkEvent)
    if job_id is not None:
        query = query.where(NetworkEvent.ingestion_job_id == job_id)
    if event_type:
        query = query.where(NetworkEvent.event_type == event_type)
    if source_name:
        query = query.where(NetworkEvent.source_name == source_name)
    if ip:
        try:
            address = str(ipaddress.ip_address(ip))
        except ValueError:
            raise AppError(422, "invalid_ip", "'ip' is not a valid IP address") from None
        if mask:
            raise AppError(403, "forbidden", "filtering by address requires the analyst role")
        query = query.where((NetworkEvent.source_ip == address) | (NetworkEvent.destination_ip == address))
    if protocol:
        query = query.where(NetworkEvent.protocol == protocol.lower())
    if data_mode:
        query = query.where(NetworkEvent.data_mode == data_mode)
    if since:
        query = query.where(NetworkEvent.timestamp >= since)
    if until:
        query = query.where(NetworkEvent.timestamp < until)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    events = db.scalars(query.order_by(NetworkEvent.id.desc()).limit(limit).offset(offset)).all()
    return NetworkEventPage(items=[NetworkEventOut.from_event(e, mask=mask, include_raw=False) for e in events],
                            total=total, limit=limit, offset=offset)


@router.get("/jobs", response_model=IngestionJobPage)
def list_jobs(
    status: JobStatus | None = None,
    source_type: SourceType | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(viewer),
    db: Session = Depends(get_db),
) -> IngestionJobPage:
    query = select(IngestionJob)
    if status:
        query = query.where(IngestionJob.status == status)
    if source_type:
        query = query.where(IngestionJob.source_type == source_type)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    jobs = db.scalars(query.order_by(IngestionJob.id.desc()).limit(limit).offset(offset)).all()
    return IngestionJobPage(items=[IngestionJobOut.from_job(j) for j in jobs], total=total, limit=limit,
                            offset=offset)


@router.get("/jobs/{job_id}", response_model=IngestionJobDetail)
def get_job(job_id: int, _: User = Depends(viewer), db: Session = Depends(get_db)) -> IngestionJobDetail:
    return _job_detail(db, _get_job(db, job_id))


@router.post("/jobs/{job_id}/reprocess", status_code=202, response_model=UploadAccepted)
def reprocess_job(job_id: int, request: Request, user: User = Depends(analyst),
                  db: Session = Depends(get_db)) -> UploadAccepted:
    job = _get_job(db, job_id)
    ingestion.prepare_reprocess(db, job, user.id)
    db.commit()
    _runner(request).submit(job.id)
    return UploadAccepted(job=IngestionJobOut.from_job(job), status_url=_status_url(request, job.id))


@router.get("/jobs/{job_id}/raw")
def download_raw(job_id: int, user: User = Depends(analyst), db: Session = Depends(get_db),
                 settings: Settings = Depends(get_settings_dep)) -> FileResponse:
    job = _get_job(db, job_id)
    path = Path(job.stored_path) if job.stored_path else None
    if path is None or job.raw_deletion_requested_at or job.raw_deleted_at or not path.is_file() \
            or not path.resolve().is_relative_to(settings.upload_dir.resolve()):
        raise AppError(404, "raw_file_unavailable", "the raw file of this job is no longer available")
    append_audit(db, action="events.raw_downloaded", user_id=user.id, entity_type="ingestion_job", entity_id=job.id,
                 details={"sha256": job.file_sha256})
    db.commit()
    name = job.original_filename or f"job-{job.id}{path.suffix}"
    return FileResponse(path, media_type="application/octet-stream", filename=name,
                        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})


@router.delete("/jobs/{job_id}/raw", response_model=IngestionJobOut)
def delete_raw(job_id: int, user: User = Depends(admin), db: Session = Depends(get_db),
               settings: Settings = Depends(get_settings_dep)) -> IngestionJobOut:
    """Queue the raw file on the retention deletion queue and try to delete it at once.

    The job row, its hash and its normalized events are kept. If the file cannot be
    deleted now, it stays queued and the retention run retries it.
    """
    job = _get_job(db, job_id)
    item = ingestion.request_raw_deletion(db, settings, job, user.id)
    db.commit()
    now = datetime.now(timezone.utc)
    process_pending_deletions(db, settings, now, RetentionReport(run_at=now.isoformat(), dry_run=False),
                              only_ids=[item.id])
    db.refresh(job)
    return IngestionJobOut.from_job(job)


@router.get("/{event_id}", response_model=NetworkEventOut)
def get_event(event_id: int, user: User = Depends(viewer), db: Session = Depends(get_db)) -> NetworkEventOut:
    event = db.get(NetworkEvent, event_id)
    if event is None:
        raise AppError(404, "event_not_found", "event not found")
    mask = ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST]
    return NetworkEventOut.from_event(event, mask=mask, include_raw=not mask)
