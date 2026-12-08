"""Parser for structured JSON security events (FR-01 "structured JSON security events").

Accepted layouts: a JSON array of events, an object {"events": [...]}, or JSON Lines.
Each event needs `event_type`; the other fields are optional and are never invented:

    {"timestamp": "2026-11-30T10:00:00Z", "event_type": "auth_failure",
     "source_ip": "198.51.100.23", "destination_ip": "10.0.0.22",
     "source_port": 50122, "destination_port": 22, "protocol": "tcp",
     "metadata": {"service": "ssh", "username": "root"}}

`timestamp` may be ISO 8601 with a time zone, or Unix seconds. Unknown fields are
kept in the (redacted) raw record. record_offset is the line's byte offset for
JSON Lines, and the item index for arrays.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.collection.lines import iter_lines
from app.collection.redaction import redact_record
from app.schemas.events import EVENT_TYPE_PATTERN, NormalizedEvent, RejectedRecord, rejection_reason

ParsedRecord = NormalizedEvent | RejectedRecord


class StructuredEventIn(BaseModel):
    model_config = ConfigDict(extra="allow")

    event_type: str = Field(pattern=EVENT_TYPE_PATTERN)
    timestamp: datetime | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _epoch_or_iso(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("timestamp must be ISO 8601 or Unix seconds")
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, tz=timezone.utc)
        return value


def normalize_structured(item: Any, offset: int) -> ParsedRecord:
    if not isinstance(item, dict):
        return RejectedRecord(record_offset=offset, reason="event is not a JSON object")
    try:
        parsed = StructuredEventIn.model_validate(item)
        raw, changed, _ = redact_record(item)
        metadata, meta_changed, _ = redact_record(parsed.metadata)
        return NormalizedEvent(
            event_type=parsed.event_type, source_name="json", timestamp=parsed.timestamp,
            source_ip=parsed.source_ip, destination_ip=parsed.destination_ip,
            source_port=parsed.source_port, destination_port=parsed.destination_port,
            protocol=parsed.protocol, record_offset=offset, metadata=metadata, raw=raw,
            redacted=changed or meta_changed,
        )
    except ValidationError as error:
        return RejectedRecord(record_offset=offset, reason=rejection_reason(error))


def _first_significant_byte(path: Path) -> bytes:
    with path.open("rb") as handle:
        while chunk := handle.read(4096):
            stripped = chunk.lstrip()
            if stripped:
                return stripped[:1]
    return b""


def parse_json_events(path: Path, filename: str = "") -> Iterator[ParsedRecord]:
    first = _first_significant_byte(path)
    if first == b"[" or (first == b"{" and _is_single_document(path)):
        try:
            with path.open("r", encoding="utf-8") as handle:
                document = json.load(handle)
        except (UnicodeDecodeError, json.JSONDecodeError):
            yield RejectedRecord(record_offset=0, reason="file is not valid JSON")
            return
        items = document.get("events") if isinstance(document, dict) else document
        if not isinstance(items, list):
            yield RejectedRecord(record_offset=0, reason='expected a JSON array or an object with "events"')
            return
        for index, item in enumerate(items):
            yield normalize_structured(item, index)
        return
    for line in iter_lines(path):
        if line.text is None:
            yield RejectedRecord(record_offset=line.offset, reason=line.error or "unreadable line")
            continue
        try:
            item = json.loads(line.text)
        except json.JSONDecodeError:
            yield RejectedRecord(record_offset=line.offset, reason="line is not valid JSON")
            continue
        yield normalize_structured(item, line.offset)


def _is_single_document(path: Path) -> bool:
    """A file starting with "{" is either one {"events": [...]} document or JSON Lines."""
    for line in iter_lines(path):
        if line.text is None:
            return False
        try:
            first = json.loads(line.text)
        except json.JSONDecodeError:
            return True  # a multi-line pretty-printed document
        return isinstance(first, dict) and "events" in first and "event_type" not in first
    return False
