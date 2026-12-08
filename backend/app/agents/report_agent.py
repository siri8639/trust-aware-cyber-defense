"""Agent 7: Report Generation (design: "Agents", row 7).

Input: a stored incident id, a format (json, markdown, pdf) and a variant (redacted by
default, or full). Output: the stored report: its id, SHA-256, completeness and missing parts.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.agents.base_agent import AgentError, BaseAgent
from app.config import Settings
from app.models import Incident, Report
from app.models.enums import RedactionLevel, ReportFormat
from app.reports.builder import build_document, to_markdown, to_pdf

EXTENSIONS = {ReportFormat.JSON: ".json", ReportFormat.MARKDOWN: ".md", ReportFormat.PDF: ".pdf"}


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: int = Field(ge=1)
    format: ReportFormat = ReportFormat.PDF
    redaction_level: RedactionLevel = RedactionLevel.REDACTED
    generated_by: int | None = None


class ReportOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report_id: int
    incident_id: int
    format: ReportFormat
    redaction_level: RedactionLevel
    content_sha256: str
    size_bytes: int
    complete: bool
    missing_parts: list[str]


class ReportAgent(BaseAgent[ReportRequest, ReportOutput]):
    name: ClassVar[str] = "report_generation"
    version: ClassVar[str] = "1.0.0"
    input_model: ClassVar[type[BaseModel]] = ReportRequest
    output_model: ClassVar[type[BaseModel]] = ReportOutput

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings

    def evidence_refs(self, data: ReportRequest, output: ReportOutput | None) -> list[str]:
        return [f"incident:{data.incident_id}"] + ([f"report:{output.report_id}"] if output else [])

    def run(self, data: ReportRequest, session: Session, execution_id: uuid.UUID) -> ReportOutput:
        incident = session.get(Incident, data.incident_id)
        if incident is None:
            raise AgentError(f"incident {data.incident_id} does not exist")
        document = build_document(session, incident, data.redaction_level)
        if data.format is ReportFormat.JSON:
            content = json.dumps(document, indent=2, default=str).encode("utf-8")
        elif data.format is ReportFormat.MARKDOWN:
            content = to_markdown(document).encode("utf-8")
        else:
            content = to_pdf(to_markdown(document))
        folder = self.settings.report_dir
        folder.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(content).hexdigest()
        path = folder / f"{uuid.uuid4().hex}{EXTENSIONS[data.format]}"
        temporary = path.with_suffix(path.suffix + ".partial")
        temporary.write_bytes(content)
        os.replace(temporary, path)
        report = Report(incident_id=incident.id, format=data.format, redaction_level=data.redaction_level,
                        storage_path=str(path), content_sha256=digest, generated_by=data.generated_by)
        session.add(report)
        session.flush()
        return ReportOutput(report_id=report.id, incident_id=incident.id, format=data.format,
                            redaction_level=data.redaction_level, content_sha256=digest, size_bytes=len(content),
                            complete=document["complete"], missing_parts=document["missing_parts"])
