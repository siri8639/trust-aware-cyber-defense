"""Agent execution records and the append-only audit log."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_column, str_enum, timestamp_column
from app.models.enums import AgentStatus, FileDeletionStatus, RetentionRunStatus


class AgentExecution(Base):
    """One agent run inside one workflow execution. Inputs and outputs are hashed for replay."""

    __tablename__ = "agent_executions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    execution_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    agent_version: Mapped[str] = mapped_column(String(30), nullable=False)
    input_reference: Mapped[str | None] = mapped_column(String(255))
    input_hash: Mapped[str | None] = mapped_column(String(64))
    output: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    output_hash: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[AgentStatus] = mapped_column(str_enum(AgentStatus, "status"), nullable=False)
    started_at: Mapped[datetime | None] = timestamp_column()
    finished_at: Mapped[datetime | None] = timestamp_column()
    execution_time_ms: Mapped[int | None] = mapped_column(Integer)
    error_message: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at_column()


class AuditLog(Base):
    """Tamper-evident log: each row stores the hash of the previous row.

    A database trigger (see the initial migration) rejects UPDATE and TRUNCATE, and
    rejects DELETE unless the retention job has switched on tacd.audit_retention.
    """

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    entity_type: Mapped[str | None] = mapped_column(String(50))
    entity_id: Mapped[str | None] = mapped_column(String(100))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class AuditCheckpoint(Base):
    """Links one archive file of deleted audit rows to the chain that remains.

    first_prev_hash must equal the previous checkpoint's last_row_hash (or the
    genesis hash), and the first audit row still in the database must have
    prev_hash equal to the newest checkpoint's last_row_hash. Append-only.
    """

    __tablename__ = "audit_checkpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    archive_file: Mapped[str] = mapped_column(String(255), nullable=False)  # file name inside the archive folder
    archive_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    first_archived_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_archived_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False)
    first_prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    last_row_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = created_at_column()


class RetentionRun(Base):
    """History of retention executions, including dry runs and failures. Append-only."""

    __tablename__ = "retention_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[RetentionRunStatus] = mapped_column(str_enum(RetentionRunStatus, "status"), nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(50), nullable=False)
    report: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = created_at_column()


class PendingFileDeletion(Base):
    """Durable queue of files to delete. A failed deletion stays pending and is
    retried on the next retention run, including after a restart."""

    __tablename__ = "pending_file_deletions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    reason: Mapped[str] = mapped_column(String(30), nullable=False)
    ingestion_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("ingestion_jobs.id", ondelete="SET NULL"), index=True
    )
    status: Mapped[FileDeletionStatus] = mapped_column(
        str_enum(FileDeletionStatus, "status"), nullable=False, default=FileDeletionStatus.PENDING, index=True
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(String(200))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_attempt_at: Mapped[datetime | None] = timestamp_column()
    deleted_at: Mapped[datetime | None] = timestamp_column()
