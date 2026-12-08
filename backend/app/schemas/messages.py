"""The message envelope every agent output travels in (design: Agent contracts, "Shared state and messages").

An envelope carries: message id, execution id, sender agent, schema version,
timestamp, payload and evidence references. It is validated at every boundary;
an invalid envelope stops that branch and is recorded.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.0"
# Versions a receiver understands. An envelope with any other version is rejected at the boundary,
# like any other invalid envelope, rather than read with the wrong meaning.
SUPPORTED_SCHEMA_VERSIONS = frozenset({SCHEMA_VERSION})


class AgentMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    message_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    execution_id: uuid.UUID
    sender_agent: str = Field(pattern=r"^[a-z_]{3,50}$")
    schema_version: str = Field(default=SCHEMA_VERSION, pattern=r"^\d+\.\d+$")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    status: str = Field(pattern=r"^(succeeded|failed)$")
    payload: dict[str, Any]
    # e.g. "ingestion_job:12", "sha256:<file hash>", later "evidence_root:<id>"
    evidence_refs: list[str] = Field(default_factory=list, max_length=1000)
    error: str | None = Field(default=None, max_length=300)

    @field_validator("schema_version")
    @classmethod
    def _supported(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema version {value} (supported: {', '.join(sorted(SUPPORTED_SCHEMA_VERSIONS))})")
        return value
