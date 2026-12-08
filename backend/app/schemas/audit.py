"""Response models for the audit API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.models.enums import RetentionRunStatus


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    action: str
    entity_type: str | None
    entity_id: str | None
    details: dict[str, Any]  # already redacted when written
    timestamp: datetime
    prev_hash: str
    row_hash: str


class AuditLogPage(BaseModel):
    items: list[AuditLogOut]
    total: int
    limit: int
    offset: int


class RetentionRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    started_at: datetime
    finished_at: datetime
    dry_run: bool
    status: RetentionRunStatus
    triggered_by: str
    report: dict[str, Any] | None
    error: str | None


class RetentionRunPage(BaseModel):
    items: list[RetentionRunOut]
    total: int
    limit: int
    offset: int
