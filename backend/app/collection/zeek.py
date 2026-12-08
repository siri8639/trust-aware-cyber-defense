"""Parser for Zeek logs (FR-01), in Zeek's tab-separated format or JSON Lines.

The log type ("path": conn, http, ssh, dns, notice ...) comes from the #path
header (TSV), a _path field (JSON), the file name (conn.log, http.00:00:00.log),
or as a last resort the fields present. Common fields are mapped to the
normalized event; per-type fields useful for detection go into metadata. Zeek's
"-" (unset) becomes null; nothing is filled in.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from app.collection.lines import iter_lines
from app.collection.redaction import redact_record, redact_url
from app.schemas.events import NormalizedEvent, RejectedRecord, SkippedRecord, rejection_reason

ParsedRecord = NormalizedEvent | RejectedRecord | SkippedRecord

PATH_FIELDS = {  # per log type: Zeek field -> metadata key
    "conn": {"uid": "uid", "service": "service", "duration": "duration", "orig_bytes": "orig_bytes",
             "resp_bytes": "resp_bytes", "conn_state": "conn_state", "orig_pkts": "orig_pkts",
             "resp_pkts": "resp_pkts", "history": "history", "local_orig": "local_orig"},
    "http": {"uid": "uid", "method": "method", "host": "host", "uri": "uri", "status_code": "status_code",
             "user_agent": "user_agent", "request_body_len": "request_body_len"},
    "ssh": {"uid": "uid", "auth_success": "auth_success", "auth_attempts": "auth_attempts",
            "direction": "direction", "client": "client", "server": "server", "version": "version"},
    "dns": {"uid": "uid", "query": "query", "qtype_name": "qtype_name", "rcode_name": "rcode_name"},
    "notice": {"uid": "uid", "note": "note", "msg": "msg", "sub": "sub"},
    "ftp": {"uid": "uid", "command": "command", "reply_code": "reply_code"},
}
_FILE_PATH = re.compile(r"^([a-z_]+)(?:\.[^/\\]*)?\.(?:log|json|jsonl|txt)$")


def infer_path(record: dict[str, Any], filename: str) -> str:
    if isinstance(record.get("_path"), str):
        return record["_path"]
    match = _FILE_PATH.match(Path(filename).name.lower()) if filename else None
    if match and match.group(1) in PATH_FIELDS:
        return match.group(1)
    if "conn_state" in record:
        return "conn"
    if "method" in record and "uri" in record:
        return "http"
    if "auth_success" in record or "auth_attempts" in record:
        return "ssh"
    if "note" in record:
        return "notice"
    if "query" in record and "qtype_name" in record:
        return "dns"
    return "unknown"


def _timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except ValueError:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("timestamp has no time zone") from None
            return parsed
    raise ValueError("unsupported timestamp")


def normalize_zeek(record: dict[str, Any], path: str, offset: int) -> ParsedRecord:
    try:
        timestamp = _timestamp(record.get("ts"))
    except (ValueError, OverflowError, OSError):
        return RejectedRecord(record_offset=offset, reason="ts: not a valid Zeek timestamp")
    source_ip = record.get("id.orig_h", record.get("src"))
    destination_ip = record.get("id.resp_h", record.get("dst"))
    metadata: dict[str, Any] = {"zeek_path": path}
    for field, key in PATH_FIELDS.get(path, {"uid": "uid"}).items():
        if record.get(field) is not None:
            metadata[key] = redact_url(record[field]) if field == "uri" else record[field]
    try:
        source_port, destination_port = _port(record.get("id.orig_p")), _port(record.get("id.resp_p"))
    except (ValueError, TypeError):
        return RejectedRecord(record_offset=offset, reason="port: not a number")
    raw, changed, _ = redact_record(record)
    uri_changed = "uri" in metadata and metadata["uri"] != record.get("uri")
    try:
        return NormalizedEvent(
            event_type=f"zeek.{path}", source_name="zeek", timestamp=timestamp,
            source_ip=source_ip, destination_ip=destination_ip,
            source_port=source_port, destination_port=destination_port,
            protocol=record.get("proto"), record_offset=offset, metadata=metadata, raw=raw,
            redacted=changed or uri_changed,
        )
    except ValidationError as error:
        return RejectedRecord(record_offset=offset, reason=rejection_reason(error))


def _port(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("port is a boolean")
    return int(value)


# --- Tab-separated format ----------------------------------------------------------


class _TsvHeader:
    def __init__(self) -> None:
        self.separator = "\t"
        self.set_separator = ","
        self.empty = "(empty)"
        self.unset = "-"
        self.path = "unknown"
        self.fields: list[str] = []
        self.types: list[str] = []

    def directive(self, text: str) -> None:
        name, _, value = text[1:].partition(self.separator if not text.startswith("#separator") else " ")
        if name == "separator":
            self.separator = value.encode("utf-8").decode("unicode_escape")
        elif name == "set_separator":
            self.set_separator = value
        elif name == "empty_field":
            self.empty = value
        elif name == "unset_field":
            self.unset = value
        elif name == "path":
            self.path = value
        elif name == "fields":
            self.fields = value.split(self.separator)
        elif name == "types":
            self.types = value.split(self.separator)

    def convert(self, raw: str, kind: str) -> Any:
        if raw == self.unset:
            return None
        if raw == self.empty:
            return [] if kind.startswith(("set", "vector")) else ""
        if kind.startswith(("set", "vector")):
            inner = kind[kind.index("[") + 1:-1] if "[" in kind else "string"
            return [self.convert(item, inner) for item in raw.split(self.set_separator)]
        if kind in {"count", "int", "port"}:
            return int(raw)
        if kind in {"double", "interval"}:
            return float(raw)
        if kind == "time":
            return float(raw)
        if kind == "bool":
            return raw == "T"
        return raw


def _parse_tsv(path: Path, filename: str) -> Iterator[ParsedRecord]:
    header = _TsvHeader()
    for line in iter_lines(path):
        if line.text is None:
            yield RejectedRecord(record_offset=line.offset, reason=line.error or "unreadable line")
            continue
        if line.text.startswith("#"):
            if line.text.startswith(("#close", "#open")):
                continue
            header.directive(line.text)
            continue
        if not header.fields:
            yield RejectedRecord(record_offset=line.offset, reason="data line before the #fields header")
            continue
        values = line.text.split(header.separator)
        if len(values) != len(header.fields):
            yield RejectedRecord(record_offset=line.offset,
                                 reason=f"expected {len(header.fields)} fields, found {len(values)}")
            continue
        try:
            types = header.types if len(header.types) == len(header.fields) else ["string"] * len(values)
            record = {field: header.convert(value, kind) for field, value, kind in zip(header.fields, values, types)}
        except ValueError:
            yield RejectedRecord(record_offset=line.offset, reason="a field does not match its declared Zeek type")
            continue
        path_name = header.path if header.path != "unknown" else infer_path(record, filename)
        yield normalize_zeek(record, path_name, line.offset)


def _parse_json(path: Path, filename: str) -> Iterator[ParsedRecord]:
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
        yield normalize_zeek(record, infer_path(record, filename), line.offset)


def parse_zeek(path: Path, filename: str = "") -> Iterator[ParsedRecord]:
    with path.open("rb") as handle:
        start = handle.read(64).lstrip()
    # Zeek JSON lines always start with "{"; anything else is the tab-separated format.
    if start.startswith(b"{"):
        yield from _parse_json(path, filename)
    else:
        yield from _parse_tsv(path, filename)
