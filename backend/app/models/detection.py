"""Detection outputs, ML model versions and cached threat intelligence."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_column, str_enum, timestamp_column
from app.models.enums import AlertStatus, AttackCategory, DetectionMethod, IntelMode, Severity


class ModelVersion(Base):
    """A trained ML model with the exact data and settings that produced it."""

    __tablename__ = "model_versions"
    __table_args__ = (UniqueConstraint("name", "version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(50), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset_hashes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    training_settings: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    metrics: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = created_at_column()


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint("detection_confidence >= 0 AND detection_confidence <= 1", name="confidence_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    # Representative event; the full evidence set is in evidence_root_ids.
    event_id: Mapped[int | None] = mapped_column(ForeignKey("network_events.id", ondelete="SET NULL"), index=True)
    execution_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    attack_type: Mapped[AttackCategory] = mapped_column(str_enum(AttackCategory, "attack_type"), nullable=False)
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"), nullable=False)
    severity_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    detection_confidence: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    confidence_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    detection_source: Mapped[str] = mapped_column(String(100), nullable=False)
    detection_method: Mapped[DetectionMethod] = mapped_column(
        str_enum(DetectionMethod, "detection_method"), nullable=False
    )
    detector_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    detector_version: Mapped[str] = mapped_column(String(50), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(100))
    rule_version: Mapped[str | None] = mapped_column(String(50))
    model_version_id: Mapped[int | None] = mapped_column(ForeignKey("model_versions.id", ondelete="RESTRICT"))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    evidence_root_ids: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False)
    status: Mapped[AlertStatus] = mapped_column(
        str_enum(AlertStatus, "status"), nullable=False, default=AlertStatus.NEW, index=True
    )
    created_at: Mapped[datetime] = created_at_column()


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"
    __table_args__ = (
        UniqueConstraint("indicator", "source"),
        CheckConstraint("reputation IS NULL OR (reputation >= 0 AND reputation <= 1)", name="reputation_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    indicator: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    indicator_type: Mapped[str] = mapped_column(String(30), nullable=False)
    source: Mapped[str] = mapped_column(String(50), nullable=False)
    mode: Mapped[IntelMode] = mapped_column(str_enum(IntelMode, "mode"), nullable=False)
    reputation: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    intelligence_data: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    stale: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = timestamp_column()
