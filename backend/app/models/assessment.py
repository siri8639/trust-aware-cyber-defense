"""Trust evaluations, decisions and the versioned configuration they depend on."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, Boolean, CheckConstraint, ForeignKey, Integer, Numeric, String, Text, Uuid
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_column, str_enum
from app.models.enums import ConfidenceStatus, DecisionAction

TRUST_FACTOR_COLUMNS = (
    "source_reliability",
    "detection_confidence",
    "historical_detector_precision",
    "source_reputation",
    "agent_consensus",
    "evidence_quality",
    "information_freshness",
)


def _unit_interval(column: str) -> CheckConstraint:
    return CheckConstraint(f"{column} IS NULL OR ({column} >= 0 AND {column} <= 1)", name=f"{column}_range")


class TrustWeightSet(Base):
    """Immutable once used by an evaluation; a change creates a new version."""

    __tablename__ = "trust_weight_sets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    weights: Mapped[dict[str, float]] = mapped_column(JSONB, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created_at_column()


class TrustEvaluation(Base):
    __tablename__ = "trust_evaluations"
    __table_args__ = (
        *(_unit_interval(column) for column in TRUST_FACTOR_COLUMNS),
        CheckConstraint("trust_score IS NULL OR (trust_score >= 0 AND trust_score <= 100)", name="score_range"),
        CheckConstraint("coverage >= 0 AND coverage <= 1", name="coverage_range"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    execution_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    # Factor values: null means "no data" and is never replaced by a guess.
    source_reliability: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    detection_confidence: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    historical_detector_precision: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    source_reputation: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    agent_consensus: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    evidence_quality: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    information_freshness: Mapped[Decimal | None] = mapped_column(Numeric(5, 4))
    trust_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 2))
    coverage: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    confidence_status: Mapped[ConfidenceStatus] = mapped_column(
        str_enum(ConfidenceStatus, "confidence_status"), nullable=False, default=ConfidenceStatus.NOT_QUANTIFIED
    )
    flags: Mapped[list[str]] = mapped_column(ARRAY(String(40)), nullable=False, default=list)
    weight_set_id: Mapped[int] = mapped_column(ForeignKey("trust_weight_sets.id", ondelete="RESTRICT"), nullable=False)
    factor_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = created_at_column()


class DecisionPolicyVersion(Base):
    __tablename__ = "decision_policy_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    version: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = created_at_column()


class Decision(Base):
    __tablename__ = "decisions"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False, index=True)
    execution_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    action: Mapped[DecisionAction] = mapped_column(str_enum(DecisionAction, "action"), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(20), nullable=False)
    policy_version_id: Mapped[int] = mapped_column(
        ForeignKey("decision_policy_versions.id", ondelete="RESTRICT"), nullable=False
    )
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = created_at_column()
