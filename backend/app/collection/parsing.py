"""Parser registry: one entry point per supported source type."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

from app.collection.json_events import parse_json_events
from app.collection.pcap import parse_pcap
from app.collection.suricata import parse_suricata
from app.collection.zeek import parse_zeek
from app.models.enums import SourceType
from app.schemas.events import NormalizedEvent, RejectedRecord, SkippedRecord

ParsedRecord = NormalizedEvent | RejectedRecord | SkippedRecord
Parser = Callable[..., Iterator[ParsedRecord]]

PARSERS: dict[SourceType, Parser] = {
    SourceType.PCAP: parse_pcap,
    SourceType.ZEEK: parse_zeek,
    SourceType.SURICATA: parse_suricata,
    SourceType.JSON: parse_json_events,
}


def parse_file(source_type: SourceType, path: Path, filename: str = "", *,
               pcap_idle_seconds: float = 60.0, pcap_max_open_flows: int = 200_000) -> Iterator[ParsedRecord]:
    if source_type is SourceType.PCAP:
        return parse_pcap(path, filename, idle_seconds=pcap_idle_seconds, max_open_flows=pcap_max_open_flows)
    return PARSERS[source_type](path, filename)
