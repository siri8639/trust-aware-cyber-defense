"""Incidents, analyst feedback, response actions and reports."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Integer, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.config import ResponseMode
from app.models.base import Base, created_at_column, str_enum, timestamp_column
from app.models.enums import (
    AttackCategory,
    AuthorizationStatus,
    DecisionAction,
    ExecutionStatus,
    FeedbackType,
    IncidentStatus,
    RedactionLevel,
    ReportFormat,
    ResponseActionType,
    Severity,
)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint("trust_score IS NULL OR (trust_score >= 0 AND trust_score <= 100)", name="score_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    # Primary alert. RESTRICT: an alert behind a kept incident cannot be deleted by retention.
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="RESTRICT"), nullable=False, index=True)
    incident_name: Mapped[str] = mapped_column(String(200), nullable=False)
    attack_type: Mapped[AttackCategory] = mapped_column(str_enum(AttackCategory, "attack_type"), nullable=False)
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    trust_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 2))
    decision: Mapped[DecisionAction | None] = mapped_column(str_enum(DecisionAction, "decision"))
    incident_status: Mapped[IncidentStatus] = mapped_column(
        str_enum(IncidentStatus, "incident_status"), nullable=False, default=IncidentStatus.OPEN, index=True
    )
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    created_at: Mapped[datetime] = created_at_column()
    # Refreshed by the ORM on every UPDATE of the row.
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class IncidentAlert(Base):
    """Further alerts grouped under one incident."""

    __tablename__ = "incident_alerts"

    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="RESTRICT"), primary_key=True)


class AnalystFeedback(Base):
    """Only verified, non-voided feedback changes historical detector precision."""

    __tablename__ = "analyst_feedback"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    feedback_type: Mapped[FeedbackType] = mapped_column(str_enum(FeedbackType, "feedback_type"), nullable=False)
    comments: Mapped[str | None] = mapped_column(Text)
    verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    detector_id: Mapped[str | None] = mapped_column(String(100), index=True)
    rule_version: Mapped[str | None] = mapped_column(String(50))
    voided: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    voided_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    voided_at: Mapped[datetime | None] = timestamp_column()
    created_at: Mapped[datetime] = created_at_column()


class ResponseAction(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        CheckConstraint("trust_score IS NULL OR (trust_score >= 0 AND trust_score <= 100)", name="score_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    decision_id: Mapped[int | None] = mapped_column(ForeignKey("decisions.id", ondelete="SET NULL"))
    action_type: Mapped[ResponseActionType] = mapped_column(
        str_enum(ResponseActionType, "action_type"), nullable=False
    )
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[ResponseMode] = mapped_column(str_enum(ResponseMode, "mode"), nullable=False)
    trust_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 2))
    authorization_status: Mapped[AuthorizationStatus] = mapped_column(
        str_enum(AuthorizationStatus, "authorization_status"), nullable=False
    )
    approved_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    execution_status: Mapped[ExecutionStatus] = mapped_column(
        str_enum(ExecutionStatus, "execution_status"), nullable=False
    )
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    executed_at: Mapped[datetime | None] = timestamp_column()
    created_at: Mapped[datetime] = created_at_column()


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    format: Mapped[ReportFormat] = mapped_column(str_enum(ReportFormat, "format"), nullable=False)
    redaction_level: Mapped[RedactionLevel] = mapped_column(
        str_enum(RedactionLevel, "redaction_level"), nullable=False
    )
    storage_path: Mapped[str] = mapped_column(String(500), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created_at_column()
