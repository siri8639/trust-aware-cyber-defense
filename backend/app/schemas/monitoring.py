"""Response shapes for the Monitoring API (/events).

Role-based visibility (design: "Privacy and data retention"):
  - Viewers see events with internal (private, loopback, link-local, unique-local)
    addresses partly masked, inside metadata too, and never see raw_data.
  - Analysts and admins see full addresses; raw_data only on the single-event endpoint.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.models import IngestionJob, NetworkEvent
from app.models.enums import DataMode, JobStatus, SourceType


# Internal address space only. (Python's is_private also covers documentation and
# benchmarking ranges, which are not internal, so it is not used here.)
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10"))


def is_internal(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address.version == net.version and address in net for net in INTERNAL_NETWORKS)


def mask_ip(value: str | None) -> str | None:
    """Partly mask internal addresses: 10.1.2.3 -> 10.1.x.x, fd00:1:2:3::5 -> fd00:1:x:x:x:x:x:x."""
    if value is None:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value
    if not is_internal(address):
        return str(address)
    if address.version == 4:
        a, b, *_ = str(address).split(".")
        return f"{a}.{b}.x.x"
    if address.ipv4_mapped is not None:
        a, b, *_ = str(address.ipv4_mapped).split(".")
        return f"::ffff:{a}.{b}.x.x"
    groups = address.exploded.split(":")
    return ":".join(groups[:2] + ["x"] * 6)


# Candidate addresses inside free text (incident names, explanations, messages). Each candidate is
# validated with ipaddress before it is masked, so ordinary words and numbers are left alone.
_IPV4_IN_TEXT = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_IN_TEXT = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


def mask_text(text: str) -> str:
    """Mask every internal address that appears anywhere inside a string."""
    def replace(match: re.Match[str]) -> str:
        return mask_ip(match.group(0)) or match.group(0)

    return _IPV6_IN_TEXT.sub(replace, _IPV4_IN_TEXT.sub(replace, text))


def mask_values(value: Any) -> Any:
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, list):
        return [mask_values(item) for item in value]
    if isinstance(value, dict):
        return {key: mask_values(item) for key, item in value.items()}
    return value


class IngestionJobOut(BaseModel):
    id: int
    source_type: SourceType
    original_filename: str | None
    file_sha256: str | None
    size_bytes: int
    status: JobStatus
    accepted_count: int
    rejected_count: int
    error_message: str | None
    data_mode: DataMode
    uploaded_by: int | None
    created_at: datetime
    completed_at: datetime | None
    retention_until: datetime | None
    raw_available: bool
    raw_deletion_requested_at: datetime | None
    raw_deleted_at: datetime | None

    @classmethod
    def from_job(cls, job: IngestionJob) -> IngestionJobOut:
        return cls(
            id=job.id, source_type=job.source_type, original_filename=job.original_filename,
            file_sha256=job.file_sha256, size_bytes=job.size_bytes, status=job.status,
            accepted_count=job.accepted_count, rejected_count=job.rejected_count, error_message=job.error_message,
            data_mode=job.data_mode, uploaded_by=job.uploaded_by, created_at=job.created_at,
            completed_at=job.completed_at, retention_until=job.retention_until,
            raw_available=bool(job.stored_path) and job.raw_deletion_requested_at is None and job.raw_deleted_at is None,
            raw_deletion_requested_at=job.raw_deletion_requested_at, raw_deleted_at=job.raw_deleted_at)


class IngestionJobDetail(IngestionJobOut):
    # Latest Log Collection Agent result for this job: counts, reasons, duplicates, truncation.
    collection: dict[str, Any] | None = None
    execution_id: str | None = None


class IngestionJobPage(BaseModel):
    items: list[IngestionJobOut]
    total: int
    limit: int
    offset: int


class UploadAccepted(BaseModel):
    job: IngestionJobOut
    status_url: str


class SubmissionResult(BaseModel):
    job: IngestionJobDetail
    finished: bool  # false when the job is still queued or running; poll status_url
    status_url: str


class NetworkEventOut(BaseModel):
    id: int
    ingestion_job_id: int | None
    event_hash: str
    timestamp: datetime | None
    original_time_present: bool
    collected_at: datetime
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str | None
    event_type: str
    source_name: str
    data_mode: DataMode
    record_offset: int | None
    metadata: dict[str, Any]
    redacted: bool
    masked: bool
    raw_data: dict[str, Any] | None = None

    @classmethod
    def from_event(cls, event: NetworkEvent, *, mask: bool, include_raw: bool) -> NetworkEventOut:
        source = str(event.source_ip) if event.source_ip is not None else None
        destination = str(event.destination_ip) if event.destination_ip is not None else None
        metadata = event.event_metadata or {}
        if mask:
            source, destination, metadata = mask_ip(source), mask_ip(destination), mask_values(metadata)
        return cls(
            id=event.id, ingestion_job_id=event.ingestion_job_id, event_hash=event.event_hash,
            timestamp=event.timestamp, original_time_present=event.original_time_present,
            collected_at=event.collected_at, source_ip=source, destination_ip=destination,
            source_port=event.source_port, destination_port=event.destination_port, protocol=event.protocol,
            event_type=event.event_type, source_name=event.source_name, data_mode=event.data_mode,
            record_offset=event.record_offset, metadata=metadata, redacted=event.redacted, masked=mask,
            raw_data=event.raw_data if include_raw and not mask else None)


class NetworkEventPage(BaseModel):
    items: list[NetworkEventOut]
    total: int
    limit: int
    offset: int
