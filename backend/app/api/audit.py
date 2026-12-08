"""Audit API (admin only). Execution replay is added in Phase 3.9.

  GET /audit/logs             filtered, paginated audit entries (newest first)
  GET /audit/verify           hash-chain check; ?include_archives=true also checks archive files
                              and lists orphaned or unfinalized files in the archive folder
  GET /audit/retention-runs   history of retention executions (newest first)
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.errors import AppError
from app.database import get_db
from app.models import AuditLog, RetentionRun, User
from app.models.enums import UserRole
from app.schemas.audit import AuditLogOut, AuditLogPage, RetentionRunOut, RetentionRunPage
from app.services.audit import append_audit, scan_archive_folder, verify_archives, verify_chain

router = APIRouter(prefix="/audit", tags=["audit"])
admin_only = require_role(UserRole.ADMIN)


@router.get("/logs", response_model=AuditLogPage)
def list_audit_logs(
    action: str | None = Query(default=None, max_length=80, description="Exact action, e.g. auth.login"),
    action_prefix: str | None = Query(default=None, max_length=80, description="Action prefix, e.g. auth."),
    user_id: int | None = Query(default=None, ge=1),
    entity_type: str | None = Query(default=None, max_length=50),
    entity_id: str | None = Query(default=None, max_length=100),
    since: datetime | None = Query(default=None, description="Inclusive lower bound (ISO 8601)"),
    until: datetime | None = Query(default=None, description="Exclusive upper bound (ISO 8601)"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(admin_only),
    db: Session = Depends(get_db),
) -> AuditLogPage:
    if since and until and since >= until:
        raise AppError(422, "invalid_range", "'since' must be earlier than 'until'.")
    query = select(AuditLog)
    if action:
        query = query.where(AuditLog.action == action)
    if action_prefix:
        escaped = action_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(AuditLog.action.like(f"{escaped}%", escape="\\"))
    if user_id is not None:
        query = query.where(AuditLog.user_id == user_id)
    if entity_type:
        query = query.where(AuditLog.entity_type == entity_type)
    if entity_id:
        query = query.where(AuditLog.entity_id == entity_id)
    if since:
        query = query.where(AuditLog.timestamp >= since)
    if until:
        query = query.where(AuditLog.timestamp < until)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = db.scalars(query.order_by(AuditLog.id.desc()).limit(limit).offset(offset)).all()
    return AuditLogPage(items=[AuditLogOut.model_validate(r) for r in rows], total=total, limit=limit, offset=offset)


@router.get("/verify")
def verify(
    request: Request,
    include_archives: bool = Query(default=False),
    admin: User = Depends(admin_only),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Recompute the audit-log hash chain (and optionally every archive file)."""
    result: dict[str, Any] = {"chain": asdict(verify_chain(db))}
    if include_archives:
        archive_dir = request.app.state.settings.audit_archive_dir
        result["archives"] = asdict(verify_archives(db, archive_dir))
        # Orphaned files are a warning, not a verification failure; recover with `app.cli recover-archives`.
        result["archive_folder"] = asdict(scan_archive_folder(db, archive_dir))
    result["ok"] = result["chain"]["ok"] and result.get("archives", {"ok": True})["ok"]
    append_audit(db, action="audit.verified", user_id=admin.id,
                 details={"ok": result["ok"], "include_archives": include_archives})
    return result


@router.get("/retention-runs", response_model=RetentionRunPage)
def list_retention_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(admin_only),
    db: Session = Depends(get_db),
) -> RetentionRunPage:
    total = db.scalar(select(func.count()).select_from(RetentionRun)) or 0
    runs = db.scalars(select(RetentionRun).order_by(RetentionRun.id.desc()).limit(limit).offset(offset)).all()
    return RetentionRunPage(items=[RetentionRunOut.model_validate(r) for r in runs], total=total,
                            limit=limit, offset=offset)
