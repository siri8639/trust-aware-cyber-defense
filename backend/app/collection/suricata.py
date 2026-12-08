"""Parser for Suricata EVE JSON (FR-01 "Suricata alerts"), one JSON object per line.

Every event type is kept with its addresses and ports. Alerts keep their
signature details in metadata, and their payload only as signature evidence
(cut to 512 bytes, flagged sensitive). Lines with no network endpoints, such as
"stats", are skipped, not rejected.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from app.collection.lines import iter_lines
from app.collection.redaction import redact_record, redact_url
from app.schemas.events import NormalizedEvent, RejectedRecord, SkippedRecord, rejection_reason

ParsedRecord = NormalizedEvent | RejectedRecord | SkippedRecord

TYPE_FIELDS: dict[str, dict[str, str]] = {  # event_type -> {nested field: metadata key}
    "alert": {"signature_id": "signature_id", "signature": "signature", "category": "category",
              "severity": "severity", "action": "action", "rev": "rev", "gid": "gid"},
    "flow": {"pkts_toserver": "pkts_toserver", "pkts_toclient": "pkts_toclient", "bytes_toserver": "bytes_toserver",
             "bytes_toclient": "bytes_toclient", "state": "state", "reason": "reason", "start": "start", "end": "end"},
    "http": {"hostname": "hostname", "url": "url", "http_method": "http_method", "status": "status",
             "http_user_agent": "http_user_agent", "length": "length"},
    "dns": {"type": "type", "rrname": "rrname", "rrtype": "rrtype", "rcode": "rcode"},
    "ssh": {},
    "anomaly": {"type": "type", "event": "event", "layer": "layer"},
}


def _timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("timestamp is not a string")
    text = value.strip()
    # Suricata writes offsets as +0000; fromisoformat needs +00:00 on older Pythons.
    if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit():
        text = f"{text[:-2]}:{text[-2:]}"
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def normalize_suricata(record: dict[str, Any], offset: int) -> ParsedRecord:
    event_type = record.get("event_type")
    if not isinstance(event_type, str) or not event_type:
        return RejectedRecord(record_offset=offset, reason="event_type: missing")
    if record.get("src_ip") is None and record.get("dest_ip") is None:
        return SkippedRecord(record_offset=offset, reason=f"no network endpoints ({event_type[:30]})")
    try:
        timestamp = _timestamp(record.get("timestamp"))
    except ValueError:
        return RejectedRecord(record_offset=offset, reason="timestamp: not a valid ISO 8601 time")

    metadata: dict[str, Any] = {}
    for key in ("flow_id", "app_proto", "community_id", "in_iface", "direction"):
        if record.get(key) is not None:
            metadata[key] = record[key]
    nested = record.get(event_type)
    if isinstance(nested, dict):
        for field, key in TYPE_FIELDS.get(event_type, {}).items():
            if nested.get(field) is not None:
                metadata[key] = redact_url(nested[field]) if field == "url" else nested[field]
        if event_type == "ssh":
            for side in ("client", "server"):
                software = (nested.get(side) or {}).get("software_version")
                if software:
                    metadata[f"{side}_software"] = software
    raw, changed, payload_kept = redact_record(record, keep_payload=event_type == "alert")
    if payload_kept:
        metadata["payload_sensitive"] = True
    try:
        return NormalizedEvent(
            event_type=f"suricata.{event_type}"[:50].lower(), source_name="suricata", timestamp=timestamp,
            source_ip=record.get("src_ip"), destination_ip=record.get("dest_ip"),
            source_port=record.get("src_port"), destination_port=record.get("dest_port"),
            protocol=record.get("proto"), record_offset=offset, metadata=metadata, raw=raw, redacted=changed,
        )
    except ValidationError as error:
        return RejectedRecord(record_offset=offset, reason=rejection_reason(error))


def parse_suricata(path: Path, filename: str = "") -> Iterator[ParsedRecord]:
    for line in iter_lines(path):
        if line.text is None:
            yield RejectedRecord(record_offset=line.offset, reason=line.error or "unreadable line")
            continue
        try:
            record = json.loads(line.text)
        except json.JSONDecodeError:
            yield RejectedRecord(record_offset=line.offset, reason="line is not valid JSON")
            continue
        if not isinstance(record, dict):
            yield RejectedRecord(record_offset=line.offset, reason="line is not a JSON object")
            continue
        yield normalize_suricata(record, line.offset)
