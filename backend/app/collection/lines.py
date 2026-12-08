"""Streaming line reader for text logs, with byte offsets for provenance."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

MAX_LINE_BYTES = 1_048_576  # a single log line above 1 MiB is rejected, never loaded whole


@dataclass(frozen=True)
class Line:
    offset: int
    text: str | None      # None when the line was rejected
    error: str | None = None


def _drain_rest_of_line(handle: BinaryIO) -> int:
    drained = 0
    while True:
        chunk = handle.readline(65_536)
        drained += len(chunk)
        if not chunk or chunk.endswith(b"\n"):
            return drained


def iter_lines(path: Path) -> Iterator[Line]:
    """Yield each non-empty line with its byte offset. Oversized or non-UTF-8 lines are reported, not raised."""
    offset = 0
    with path.open("rb") as handle:
        while True:
            raw = handle.readline(MAX_LINE_BYTES + 1)
            if not raw:
                return
            start = offset
            offset += len(raw)
            if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
                offset += _drain_rest_of_line(handle)
                yield Line(start, None, "line longer than 1 MiB")
                continue
            stripped = raw.rstrip(b"\r\n")
            if not stripped.strip():
                continue
            try:
                yield Line(start, stripped.decode("utf-8"))
            except UnicodeDecodeError:
                yield Line(start, None, "line is not valid UTF-8")
