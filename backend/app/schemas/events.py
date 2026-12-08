"""Normalized network events: the Log Collection agent's output contract (design: Agent contracts, #1).

Every parser produces NormalizedEvent or RejectedRecord values. Fields that the
source does not contain stay None; nothing is invented. In particular the
timestamp is the source's own event time, or None when the source has none.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

EVENT_TYPE_PATTERN = r"^[a-z0-9_.]{1,50}$"
# Events claiming to be from the future are rejected; a little clock skew is tolerated.
MAX_FUTURE_SKEW = timedelta(days=1)


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str = Field(pattern=EVENT_TYPE_PATTERN)
    source_name: str = Field(min_length=1, max_length=100)
    timestamp: datetime | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=20)
    # Provenance inside the file: byte offset of the line for text logs, packet index for PCAP.
    record_offset: int = Field(ge=0)
    # Normalized network metadata kept for detection (bytes, packets, flags, HTTP method, alert id ...).
    metadata: dict[str, Any] = Field(default_factory=dict)
    # The original record after redaction; cleared by retention after its window.
    raw: dict[str, Any] | None = None
    redacted: bool = False

    @field_validator("timestamp")
    @classmethod
    def _utc_and_not_future(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("timestamp has no time zone")
        value = value.astimezone(timezone.utc)
        if value > datetime.now(timezone.utc) + MAX_FUTURE_SKEW:
            raise ValueError("timestamp is in the future")
        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError("is not a valid IP address") from None

    @field_validator("protocol")
    @classmethod
    def _lower_protocol(cls, value: str | None) -> str | None:
        return value.strip().lower() if value else None

    @property
    def original_time_present(self) -> bool:
        return self.timestamp is not None

    def event_hash(self) -> str:
        """SHA-256 of the event's content. The record offset is excluded, so the same
        record seen twice (in one file or across uploads) has the same hash and is
        stored once."""
        content = self.model_dump(mode="json", exclude={"record_offset"})
        canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class RejectedRecord(BaseModel):
    """A record that could not be normalized. The reason is a short, fixed phrase (no record content)."""

    model_config = ConfigDict(frozen=True)

    record_offset: int = Field(ge=0)
    reason: str = Field(max_length=200)


class SkippedRecord(BaseModel):
    """Not an error: comments, Suricata stats lines, non-IP packets and similar records that carry no network event."""

    model_config = ConfigDict(frozen=True)

    record_offset: int = Field(ge=0)
    reason: str = Field(max_length=200)


def rejection_reason(error: Exception) -> str:
    """Turn a validation error into a short reason that never contains the submitted value."""
    errors = getattr(error, "errors", None)
    if callable(errors):
        first = errors(include_input=False, include_url=False)[0]
        field = ".".join(str(part) for part in first["loc"]) or "record"
        message = first["msg"].removeprefix("Value error, ")
        return f"{field}: {message}"[:200]
    return type(error).__name__
