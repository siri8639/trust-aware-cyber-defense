"""Collected evidence: upload jobs, normalized network events and evidence roots."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_column, str_enum, timestamp_column
from app.models.enums import DataMode, JobStatus, SourceType


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="size_non_negative"),
        CheckConstraint("accepted_count >= 0 AND rejected_count >= 0", name="counts_non_negative"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_type: Mapped[SourceType] = mapped_column(str_enum(SourceType, "source_type"), nullable=False)
    original_filename: Mapped[str | None] = mapped_column(String(255))
    # Server-generated path inside UPLOAD_DIR; never derived from the uploaded file name.
    stored_path: Mapped[str | None] = mapped_column(String(500))
    file_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    status: Mapped[JobStatus] = mapped_column(str_enum(JobStatus, "status"), nullable=False, default=JobStatus.PENDING)
    accepted_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text)
    data_mode: Mapped[DataMode] = mapped_column(str_enum(DataMode, "data_mode"), nullable=False)
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created_at_column()
    completed_at: Mapped[datetime | None] = timestamp_column()
    retention_until: Mapped[datetime | None] = timestamp_column(index=True)
    # Set when retention queues the raw file for deletion.
    raw_deletion_requested_at: Mapped[datetime | None] = timestamp_column()
    # Set only after the file is confirmed gone from disk.
    raw_deleted_at: Mapped[datetime | None] = timestamp_column()


class NetworkEvent(Base):
    __tablename__ = "network_events"
    __table_args__ = (
        CheckConstraint("source_port IS NULL OR source_port BETWEEN 0 AND 65535", name="source_port_range"),
        CheckConstraint(
            "destination_port IS NULL OR destination_port BETWEEN 0 AND 65535", name="destination_port_range"
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ingestion_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), index=True
    )
    # SHA-256 of the normalized record; the unique index rejects duplicate events.
    event_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    # Original event time from the source. Null when the source has none (collection time is never substituted).
    timestamp: Mapped[datetime | None] = timestamp_column(index=True)
    original_time_present: Mapped[bool] = mapped_column(Boolean, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(INET, index=True)
    destination_ip: Mapped[str | None] = mapped_column(INET, index=True)
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(20))
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    data_mode: Mapped[DataMode] = mapped_column(str_enum(DataMode, "data_mode"), nullable=False)
    # Provenance inside the uploaded file: byte offset of the line, or packet index for PCAP.
    record_offset: Mapped[int | None] = mapped_column(BigInteger)
    # Normalized network metadata (bytes, packets, flags, HTTP method, alert id ...). Kept for
    # detection and evidence; unlike raw_data it is not cleared after 90 days.
    event_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
    # The original record after redaction; cleared by retention after RETENTION_EVENT_RAW_DATA_DAYS.
    raw_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = created_at_column()


class EvidenceItem(Base):
    """One independent piece of underlying evidence. Consensus counts these, not agents."""

    __tablename__ = "evidence_items"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    evidence_root_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("network_events.id", ondelete="SET NULL"), index=True)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = created_at_column()
