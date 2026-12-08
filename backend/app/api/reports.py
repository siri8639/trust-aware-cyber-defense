"""Reports API (design: API table, "Reports /reports": generate, list, download).

  POST /reports                {incident_id, format, redaction_level}   Viewer (redacted) / Analyst (full)
  GET  /reports                list (filter by incident)                Viewer
  GET  /reports/{id}/download  the file, SHA-256 checked; audited       Viewer (redacted) / Analyst (full)
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.report_agent import ReportAgent, ReportRequest
from app.api.deps import ROLE_RANK, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.models import Incident, Report, User
from app.models.enums import RedactionLevel, ReportFormat, UserRole
from app.schemas.messages import AgentMessage
from app.services.audit import append_audit

router = APIRouter(prefix="/reports", tags=["reports"])
viewer = require_role(UserRole.VIEWER)
MEDIA = {ReportFormat.JSON: "application/json", ReportFormat.MARKDOWN: "text/markdown; charset=utf-8",
         ReportFormat.PDF: "application/pdf"}


def _require_full_rights(user: User, level: RedactionLevel) -> None:
    if level is RedactionLevel.FULL and ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST]:
        raise AppError(403, "forbidden", "full (unredacted) reports need the analyst role")


def _out(r: Report) -> dict[str, Any]:
    return {"id": r.id, "incident_id": r.incident_id, "format": r.format.value,
            "redaction_level": r.redaction_level.value, "content_sha256": r.content_sha256,
            "generated_by": r.generated_by, "created_at": r.created_at}


@router.post("", response_model=AgentMessage)
def generate(body: ReportRequest, user: User = Depends(viewer), db: Session = Depends(get_db),
             settings: Settings = Depends(get_settings_dep)) -> AgentMessage:
    _require_full_rights(user, body.redaction_level)
    if db.get(Incident, body.incident_id) is None:
        raise AppError(404, "incident_not_found", "incident not found")
    request = body.model_copy(update={"generated_by": user.id})
    message = ReportAgent(settings).execute(request, db, input_reference=f"incident:{body.incident_id}")
    append_audit(db, action="report.generated", user_id=user.id, entity_type="incident", entity_id=body.incident_id,
                 details={"format": body.format.value, "variant": body.redaction_level.value, "status": message.status,
                          "report_id": message.payload.get("report_id"), "complete": message.payload.get("complete")})
    db.commit()
    return message


@router.get("")
def list_reports(incident_id: int | None = Query(default=None, ge=1), _: User = Depends(viewer),
                 db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    query = select(Report)
    if incident_id is not None:
        query = query.where(Report.incident_id == incident_id)
    return [_out(r) for r in db.scalars(query.order_by(Report.id.desc()).limit(200))]


@router.get("/{report_id}/download")
def download(report_id: int, user: User = Depends(viewer), db: Session = Depends(get_db),
             settings: Settings = Depends(get_settings_dep)) -> Response:
    report = db.get(Report, report_id)
    if report is None:
        raise AppError(404, "report_not_found", "report not found")
    _require_full_rights(user, report.redaction_level)
    path = Path(report.storage_path)
    if not path.is_file() or not path.resolve().is_relative_to(settings.report_dir.resolve()):
        raise AppError(404, "report_file_missing", "the report file is no longer available")
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != report.content_sha256:
        raise AppError(409, "report_tampered", "the report file does not match its recorded SHA-256")
    append_audit(db, action="report.downloaded", user_id=user.id, entity_type="report", entity_id=report.id,
                 details={"variant": report.redaction_level.value})
    db.commit()
    name = f"incident-{report.incident_id}-report-{report.id}-{report.redaction_level.value}{path.suffix}"
    return Response(content, media_type=MEDIA[report.format],
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store",
                             "X-Content-Type-Options": "nosniff"})
