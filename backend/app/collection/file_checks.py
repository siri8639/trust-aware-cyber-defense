"""Checks on uploaded files before any parsing (design: Threat model, "Malicious or malformed uploads").

- The extension must fit the declared source type.
- The first bytes must look like that format (PCAP magic numbers; UTF-8 text
  without NUL bytes that starts like JSON or a Zeek header).
- Compressed archives are refused outright: decompressing untrusted archives is
  how compression bombs work. Users extract files first.
- The original file name is kept for display only, cleaned of path parts and
  control characters; storage always uses a server-generated name.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath, PureWindowsPath

from app.models.enums import SourceType

HEAD_BYTES = 65_536
ALLOWED_EXTENSIONS: dict[SourceType, frozenset[str]] = {
    SourceType.PCAP: frozenset({".pcap", ".pcapng", ".cap"}),
    SourceType.ZEEK: frozenset({".log", ".json", ".jsonl", ".txt"}),
    SourceType.SURICATA: frozenset({".json", ".jsonl", ".log"}),
    SourceType.JSON: frozenset({".json", ".jsonl"}),
}
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
COMPRESSED_MAGIC = {b"\x1f\x8b": "gzip", b"PK\x03\x04": "zip", b"BZh": "bzip2", b"\xfd7zXZ\x00": "xz",
                    b"7z\xbc\xaf\x27\x1c": "7z", b"\x28\xb5\x2f\xfd": "zstd", b"Rar!": "rar"}
TEXT_START = {SourceType.ZEEK: (b"#", b"{"), SourceType.SURICATA: (b"{",), SourceType.JSON: (b"[", b"{")}


class FileCheckError(Exception):
    """The file does not match its declared type. The message is safe to show."""


def display_name(filename: str | None) -> str | None:
    """Base name only, no control characters, at most 255 characters."""
    if not filename:
        return None
    base = PureWindowsPath(PurePosixPath(filename).name).name
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return cleaned[:255] or None


def check_extension(source_type: SourceType, filename: str | None) -> str:
    name = display_name(filename) or ""
    suffix = Path(name).suffix.lower()
    allowed = ALLOWED_EXTENSIONS[source_type]
    if suffix not in allowed:
        raise FileCheckError(f"a {source_type.value} upload must end in one of: {', '.join(sorted(allowed))}")
    return suffix


def check_content(path: Path, source_type: SourceType) -> None:
    with path.open("rb") as handle:
        head = handle.read(HEAD_BYTES)
    if not head:
        raise FileCheckError("the file is empty")
    for magic, kind in COMPRESSED_MAGIC.items():
        if head.startswith(magic):
            raise FileCheckError(f"compressed files ({kind}) are not accepted; extract the file and upload it directly")
    if source_type is SourceType.PCAP:
        if not head.startswith(PCAP_MAGIC):
            raise FileCheckError("the file does not start with a PCAP or PCAPNG header")
        return
    if b"\x00" in head:
        raise FileCheckError("the file contains binary data, not text")
    text = head.rsplit(b"\n", 1)[0] if len(head) == HEAD_BYTES else head  # do not cut a character in half
    try:
        text.decode("utf-8")
    except UnicodeDecodeError:
        raise FileCheckError("the file is not UTF-8 text") from None
    if not head.lstrip().startswith(TEXT_START[source_type]):
        expected = " or ".join(repr(s.decode()) for s in TEXT_START[source_type])
        raise FileCheckError(f"a {source_type.value} file must start with {expected}")
