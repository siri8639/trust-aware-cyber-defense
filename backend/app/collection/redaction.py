"""Redaction of collected records (design: Privacy and data retention, "Redaction and access").

Applied to every raw record before it is stored:
- Authorization, Proxy-Authorization, Cookie, Set-Cookie and API-key headers -> "***"
- values of keys that look like secrets (password, token, secret, api_key ...) -> "***"
- URL query parameters with secret-looking names -> "***"; query strings longer
  than MAX_QUERY_LENGTH are cut
- packet payloads are dropped, except signature evidence on IDS alerts, which is
  cut to MAX_PAYLOAD_BYTES and flagged as sensitive
The functions return a flag saying whether anything was changed, stored in
network_events.redacted.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "***"
MAX_QUERY_LENGTH = 256
MAX_PAYLOAD_BYTES = 512
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
SENSITIVE_KEY = re.compile(r"(?i)(passw|passwd|pwd|secret|token|api[_-]?key|apikey|session|cookie|authorization|credential)")
URL_KEYS = {"uri", "url", "http_uri", "referrer", "referer", "http_refer", "location", "redirect"}
PAYLOAD_KEYS = {"payload", "payload_printable", "packet", "http_request_body", "http_response_body",
                "request_body", "response_body"}


class Redaction:
    """Collects whether a record was changed while it is redacted."""

    def __init__(self, keep_payload: bool) -> None:
        self.keep_payload = keep_payload
        self.changed = False
        self.payload_kept = False

    def url(self, value: str) -> str:
        try:
            parts = urlsplit(value)
        except ValueError:
            self.changed = True
            return REDACTED
        if not parts.query:
            return value
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        cleaned = [(k, REDACTED if SENSITIVE_KEY.search(k) else v) for k, v in pairs]
        query = urlencode(cleaned, safe="*")
        if cleaned != pairs:
            self.changed = True
        if len(query) > MAX_QUERY_LENGTH:
            query = query[:MAX_QUERY_LENGTH] + "...(truncated)"
            self.changed = True
        result = urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))
        return result if cleaned != pairs or len(parts.query) > MAX_QUERY_LENGTH else value

    def value(self, key: str, value: Any) -> Any:
        lowered = key.lower()
        if lowered in PAYLOAD_KEYS and isinstance(value, str):
            if not self.keep_payload:
                self.changed = True
                return None
            self.payload_kept = True
            if len(value.encode("utf-8")) > MAX_PAYLOAD_BYTES:
                self.changed = True
                return value.encode("utf-8")[:MAX_PAYLOAD_BYTES].decode("utf-8", errors="ignore")
            return value
        if lowered in SENSITIVE_HEADERS or (SENSITIVE_KEY.search(lowered) and isinstance(value, (str, list, dict))):
            if value not in (None, "", [], {}):
                self.changed = True
                return REDACTED
            return value
        if lowered in URL_KEYS and isinstance(value, str):
            return self.url(value)
        return self.walk(value)

    def walk(self, value: Any) -> Any:
        if isinstance(value, dict):
            # Header lists such as Suricata's [{"name": "Cookie", "value": "..."}]
            name = value.get("name")
            if isinstance(name, str) and "value" in value and (
                    name.lower() in SENSITIVE_HEADERS or SENSITIVE_KEY.search(name)):
                self.changed = True
                return {**value, "value": REDACTED}
            result = {}
            for key, item in value.items():
                cleaned = self.value(str(key), item)
                if cleaned is None and item is not None and str(key).lower() in PAYLOAD_KEYS:
                    continue  # payload dropped entirely
                result[key] = cleaned
            return result
        if isinstance(value, list):
            return [self.walk(item) for item in value]
        return value


def redact_record(record: dict[str, Any], keep_payload: bool = False) -> tuple[dict[str, Any], bool, bool]:
    """Return (redacted copy, whether anything changed, whether a payload snippet was kept)."""
    redaction = Redaction(keep_payload)
    cleaned = redaction.walk(record)
    return cleaned, redaction.changed, redaction.payload_kept


def redact_url(value: str | None) -> str | None:
    if value is None:
        return None
    return Redaction(keep_payload=False).url(value)
