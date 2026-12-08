"""Structured logging with secret scrubbing.

Every formatted log line (including tracebacks) passes through scrub_text, which
removes configured secret values, bearer tokens, JWTs, database URL passwords
and key=value pairs whose key looks sensitive. Logs carry ids, not content.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler

from app.config import Settings

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1***"),
    (re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "***"),
    (re.compile(r"(postgres(?:ql)?(?:\+\w+)?://[^:/\s@]+:)[^@\s]+@"), r"\1***@"),
    (
        # key=value, key: value, 'key': 'value' and "key": "value" forms
        re.compile(
            r"(?i)\b([\w-]*(?:password|passwd|secret|api[_-]?key|token)[\w-]*)([\"']?\s*[=:]\s*)([\"']?)[^\s,;&\"'}]+"
        ),
        r"\1\2\3***",
    ),
]
_HANDLER_TAG = "_tacd_handler"


def scrub_text(text: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class ScrubbingJsonFormatter(logging.Formatter):
    def __init__(self, secrets: list[str]) -> None:
        super().__init__()
        self._secrets = secrets

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            # Scrubbed before JSON encoding too, so escaped quotes cannot hide a secret.
            "message": scrub_text(record.getMessage(), self._secrets),
            "request_id": request_id_var.get(),
        }
        if record.exc_info:
            entry["exception"] = scrub_text(self.formatException(record.exc_info), self._secrets)
        return scrub_text(json.dumps(entry, ensure_ascii=False), self._secrets)


class ScrubbingTextFormatter(logging.Formatter):
    def __init__(self, secrets: list[str]) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")
        self._secrets = secrets

    def format(self, record: logging.LogRecord) -> str:
        return scrub_text(super().format(record), self._secrets)


def setup_logging(settings: Settings) -> None:
    """Configure the root logger once per process. Safe to call again (replaces our handlers)."""
    secrets = settings.secret_values()
    formatter: logging.Formatter = (
        ScrubbingJsonFormatter(secrets) if settings.log_format == "json" else ScrubbingTextFormatter(secrets)
    )
    root = logging.getLogger()
    for handler in [h for h in root.handlers if getattr(h, _HANDLER_TAG, False)]:
        root.removeHandler(handler)
        handler.close()

    settings.log_dir.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler(sys.stdout)
    file_handler = TimedRotatingFileHandler(
        settings.log_dir / "app.log",
        when="midnight",
        backupCount=settings.retention_app_log_days,
        encoding="utf-8",
        utc=True,
        delay=True,
    )
    for handler in (console, file_handler):
        handler.setFormatter(formatter)
        setattr(handler, _HANDLER_TAG, True)
        root.addHandler(handler)
    root.setLevel(settings.log_level)
