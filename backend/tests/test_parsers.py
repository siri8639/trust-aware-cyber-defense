"""Phase 3.2.2: parsers for PCAP, Zeek, Suricata and structured JSON, including malformed input."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.collection import samples
from app.collection.lines import MAX_LINE_BYTES, iter_lines
from app.collection.parsing import parse_file
from app.collection.pcap import InvalidCaptureFile, parse_pcap
from app.models.enums import SourceType
from app.schemas.events import NormalizedEvent, RejectedRecord, SkippedRecord


def split(records: list) -> tuple[list[NormalizedEvent], list[RejectedRecord], list[SkippedRecord]]:
    return ([r for r in records if isinstance(r, NormalizedEvent)],
            [r for r in records if isinstance(r, RejectedRecord)],
            [r for r in records if isinstance(r, SkippedRecord)])


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("samples")
    samples.write_all(folder)
    return folder


# --- Line reader -------------------------------------------------------------------


def test_line_reader_offsets_and_oversized_lines(tmp_path: Path) -> None:
    path = tmp_path / "x.log"
    path.write_bytes(b"first\n\n" + b"a" * (MAX_LINE_BYTES + 10) + b"\nlast\n" + b"\xff\xfe bad\n")
    lines = list(iter_lines(path))
    assert [(l.offset, l.text, l.error) for l in lines] == [
        (0, "first", None), (7, None, "line longer than 1 MiB"),
        (7 + MAX_LINE_BYTES + 11, "last", None), (7 + MAX_LINE_BYTES + 16, None, "line is not valid UTF-8")]


# --- PCAP ----------------------------------------------------------------------------


def test_pcap_sample_becomes_flows(sample_dir: Path) -> None:
    events, rejected, skipped = split(list(parse_file(SourceType.PCAP, sample_dir / "sample_traffic.pcap")))
    assert len(events) == 45 and not rejected
    assert [s.reason for s in skipped] == ["non-IP packet"]
    scan = [e for e in events if e.source_ip == "203.0.113.7"]
    assert len(scan) == 30 and {e.destination_ip for e in scan} == {"10.0.0.20"}
    assert Counter(e.metadata["state"] for e in scan) == {"rejected": 28, "syn_only": 2}
    https = events[0]
    assert (https.source_ip, https.destination_port, https.protocol) == ("10.0.0.5", 443, "tcp")
    assert https.metadata["packets_fwd"] == 4 and https.metadata["packets_rev"] == 3
    assert https.metadata["state"] == "established" and https.record_offset == 0
    assert https.timestamp == samples.BASE_TIME and https.raw is None  # payloads are never stored
    icmp = next(e for e in events if e.protocol == "icmp")
    assert (icmp.metadata["icmp_type"], icmp.source_port) == (8, None)


def _write(path: Path, packets: list) -> Path:
    from scapy.utils import wrpcap
    wrpcap(str(path), packets)
    return path


def test_pcap_ipv6_idle_timeout_and_flow_cap(tmp_path: Path) -> None:
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6

    def pkt(layer, sport: int, dport: int, t: float):  # noqa: ANN001, ANN202
        p = layer / TCP(sport=sport, dport=dport, flags="S")
        p.time = 1_700_000_000 + t
        return p

    packets = [pkt(IPv6(src="2001:db8::1", dst="2001:db8::2"), 1000, 80, 0),
               pkt(IPv6(src="2001:db8::1", dst="2001:db8::2"), 1000, 80, 500)]  # same 5-tuple after idle gap
    events, _, _ = split(list(parse_pcap(_write(tmp_path / "v6.pcap", packets), idle_seconds=60)))
    assert len(events) == 2 and events[0].source_ip == "2001:db8::1"

    many = [pkt(IP(src="10.0.0.1", dst="10.0.0.2"), 1000 + i, 80, i * 0.001) for i in range(50)]
    events, _, _ = split(list(parse_pcap(_write(tmp_path / "many.pcap", many), max_open_flows=10)))
    assert len(events) == 50  # evicted flows are emitted, not lost


def test_pcapng_is_read(tmp_path: Path) -> None:
    from scapy.layers.inet import IP, UDP
    from scapy.utils import PcapNgWriter
    path = tmp_path / "x.pcapng"
    packet = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5000, dport=53)
    packet.time = 1_700_000_000
    with PcapNgWriter(str(path)) as writer:
        writer.write(packet)
    events, _, _ = split(list(parse_pcap(path)))
    assert len(events) == 1 and events[0].protocol == "udp"


def test_not_a_capture_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "fake.pcap"
    path.write_bytes(b"this is not a pcap file at all" * 10)
    with pytest.raises(InvalidCaptureFile):
        list(parse_pcap(path))


def test_truncated_capture_keeps_earlier_packets(sample_dir: Path, tmp_path: Path) -> None:
    data = (sample_dir / "sample_traffic.pcap").read_bytes()
    path = tmp_path / "cut.pcap"
    path.write_bytes(data[: len(data) // 2 + 7])  # cut in the middle of a packet record
    events, rejected, _ = split(list(parse_pcap(path)))
    assert 0 < len(events) < 45
    assert [r.reason for r in rejected] == ["capture ends with an incomplete packet record"]


@pytest.mark.parametrize("cut", [5, 30])
def test_capture_cut_inside_packet_data_is_reported(sample_dir: Path, tmp_path: Path, cut: int) -> None:
    data = (sample_dir / "sample_traffic.pcap").read_bytes()
    path = tmp_path / "cut.pcap"
    path.write_bytes(data[:-cut])  # scapy itself returns the partial packet without an error
    _, rejected, _ = split(list(parse_pcap(path)))
    assert [r.reason for r in rejected] == ["capture ends with an incomplete packet record"]


def test_header_with_garbage_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1" + b"garbage" * 3)
    assert [r.reason for r in parse_pcap(path)] == ["capture ends with an incomplete packet record"]


# --- Zeek ----------------------------------------------------------------------------


def test_zeek_tsv_sample(sample_dir: Path) -> None:
    events, rejected, _ = split(list(parse_file(SourceType.ZEEK, sample_dir / "conn.log", "conn.log")))
    assert len(events) == 43 and not rejected
    first = events[0]
    assert first.event_type == "zeek.conn" and first.metadata["conn_state"] == "SF"
    assert first.metadata["orig_bytes"] == 300 and first.timestamp == samples.BASE_TIME
    scan = events[1]
    assert scan.metadata["conn_state"] == "REJ" and "duration" not in scan.metadata  # "-" stays missing


def test_zeek_json_sample_and_path_inference(sample_dir: Path) -> None:
    events, _, _ = split(list(parse_file(SourceType.ZEEK, sample_dir / "ssh.json", "ssh.json")))
    assert len(events) == 12 and {e.event_type for e in events} == {"zeek.ssh"}
    assert events[-1].metadata["auth_success"] is True and events[0].metadata["auth_attempts"] == 3


def test_zeek_malformed_lines_are_rejected_with_reasons(tmp_path: Path) -> None:
    path = tmp_path / "conn.log"
    path.write_text("1700000000.0\tC1\n"  # before #fields
                    "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.resp_h\n#types\ttime\tstring\taddr\taddr\n"
                    "1700000000.0\tC2\t10.0.0.1\t10.0.0.2\n"
                    "1700000000.0\tC3\t10.0.0.1\n"
                    "not-a-time\tC4\t10.0.0.1\t10.0.0.2\n"
                    "1700000000.0\tC5\t10.0.0.999\t10.0.0.2\n", encoding="utf-8")
    events, rejected, _ = split(list(parse_file(SourceType.ZEEK, path, "conn.log")))
    assert [e.metadata["uid"] for e in events] == ["C2"]
    assert [r.reason for r in rejected] == [
        "data line before the #fields header", "expected 4 fields, found 3",
        "a field does not match its declared Zeek type", "source_ip: is not a valid IP address"]
    assert "10.0.0.999" not in " ".join(r.reason for r in rejected)


def test_zeek_http_uri_and_password_are_redacted(tmp_path: Path) -> None:
    path = tmp_path / "http.log"
    path.write_text(json.dumps({"ts": "2026-11-30T10:00:00Z", "uid": "H1", "id.orig_h": "10.0.0.5",
                                "id.resp_h": "192.0.2.10", "method": "GET", "uri": "/a?token=s3cr3t&x=1",
                                "password": "hunter2", "username": "bob"}) + "\n", encoding="utf-8")
    event = split(list(parse_file(SourceType.ZEEK, path, "http.log")))[0][0]
    assert event.event_type == "zeek.http" and event.redacted
    assert event.metadata["uri"] == "/a?token=***&x=1"
    assert event.raw["password"] == "***" and "s3cr3t" not in json.dumps(event.raw)


# --- Suricata ------------------------------------------------------------------------


def test_suricata_sample(sample_dir: Path) -> None:
    events, rejected, skipped = split(list(parse_file(SourceType.SURICATA, sample_dir / "eve.json")))
    assert len(events) == 5 and not rejected and [s.reason for s in skipped] == ["no network endpoints (stats)"]
    alert = events[0]
    assert alert.event_type == "suricata.alert" and alert.metadata["signature_id"] == 2010937
    assert alert.timestamp == datetime(2026, 11, 30, 10, 0, 10, tzinfo=timezone.utc)
    sqli = next(e for e in events if e.metadata.get("signature_id") == 2006445)
    assert sqli.metadata["payload_sensitive"] is True and "UNION SELECT" in sqli.raw["payload_printable"]
    http = next(e for e in events if e.event_type == "suricata.http")
    assert "Summer2026" not in json.dumps(http.model_dump(mode="json"))
    assert "session=abc123" not in json.dumps(http.model_dump(mode="json")) and http.redacted


def test_suricata_rejections(tmp_path: Path) -> None:
    path = tmp_path / "eve.json"
    lines = ['{"event_type": "alert", "src_ip": "1.2.3", "dest_ip": "10.0.0.1"}',
             '{"src_ip": "10.0.0.1"}', '[1, 2]', '{broken',
             '{"timestamp": "yesterday", "event_type": "flow", "src_ip": "10.0.0.1"}',
             '{"timestamp": "2026-11-30T10:00:00.000000+0000", "event_type": "flow", "src_ip": "10.0.0.1",'
             ' "payload": "AAAA"}']
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    events, rejected, _ = split(list(parse_file(SourceType.SURICATA, path)))
    assert [r.reason for r in rejected] == ["source_ip: is not a valid IP address", "event_type: missing",
                                            "line is not a JSON object", "line is not valid JSON",
                                            "timestamp: not a valid ISO 8601 time"]
    assert len(events) == 1 and "payload" not in events[0].raw  # non-alert payloads are dropped


# --- Structured JSON -----------------------------------------------------------------


def test_json_sample_object_form(sample_dir: Path) -> None:
    events, rejected, _ = split(list(parse_file(SourceType.JSON, sample_dir / "events.json")))
    assert len(events) == 6 and not rejected
    assert events[-1].timestamp is None and not events[-1].original_time_present  # absent, not invented
    assert events[0].metadata == {"service": "ssh", "username": "root"} and events[0].record_offset == 0


def test_json_lines_array_and_rejections(tmp_path: Path) -> None:
    jsonl = tmp_path / "a.jsonl"
    jsonl.write_text("\n".join([
        json.dumps({"event_type": "login", "timestamp": 1_764_496_800, "source_ip": "10.0.0.1", "extra": "kept",
                    "api_key": "AKIA-SECRET"}),
        json.dumps({"timestamp": "2026-11-30T10:00:00"}),  # no event_type
        json.dumps({"event_type": "login", "timestamp": "2026-11-30T10:00:00"}),  # naive time
        json.dumps({"event_type": "login", "source_port": 99999}),
        "42", "{not json"]) + "\n", encoding="utf-8")
    events, rejected, _ = split(list(parse_file(SourceType.JSON, jsonl)))
    assert len(events) == 1
    assert events[0].timestamp == datetime(2025, 11, 30, 10, 0, tzinfo=timezone.utc)
    assert events[0].raw["extra"] == "kept" and events[0].raw["api_key"] == "***" and events[0].redacted
    assert [r.reason for r in rejected] == [
        "event_type: Field required", "timestamp: timestamp has no time zone",
        "source_port: Input should be less than or equal to 65535", "event is not a JSON object",
        "line is not valid JSON"]

    array = tmp_path / "b.json"
    array.write_text(json.dumps([{"event_type": "x"}, "bad", {"event_type": "y"}]), encoding="utf-8")
    events, rejected, _ = split(list(parse_file(SourceType.JSON, array)))
    assert [e.record_offset for e in events] == [0, 2] and rejected[0].record_offset == 1

    broken = tmp_path / "c.json"
    broken.write_text('[{"event_type": "x"},', encoding="utf-8")
    assert [r.reason for r in parse_file(SourceType.JSON, broken)] == ["file is not valid JSON"]


# --- Missing timestamps: kept as null in every format, never replaced by collection time ---


@pytest.mark.parametrize(("source_type", "name", "body"), [
    (SourceType.ZEEK, "conn.log",
     "#fields\tts\tuid\tid.orig_h\tid.resp_h\n#types\ttime\tstring\taddr\taddr\n-\tC1\t10.0.0.1\t10.0.0.2\n"),
    (SourceType.ZEEK, "conn.json", '{"uid": "C1", "id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}\n'),
    (SourceType.SURICATA, "eve.json", '{"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"}\n'),
    (SourceType.JSON, "e.json", '[{"event_type": "x"}, {"event_type": "y", "timestamp": null}]'),
])
def test_missing_timestamp_stays_missing(tmp_path: Path, source_type: SourceType, name: str, body: str) -> None:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    events, rejected, _ = split(list(parse_file(source_type, path, name)))
    assert events and not rejected
    assert all(e.timestamp is None and not e.original_time_present for e in events)
