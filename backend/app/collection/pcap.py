"""PCAP / PCAPNG parser (FR-01 "PCAP-based traffic analysis").

Packets are assembled into bidirectional flows, and each flow becomes one
normalized event ("pcap.flow"). One event per packet would be far too many to
store or analyse, and flows carry what detection needs: who started the
connection, packet and byte counts each way, TCP flags, and how the connection
ended (for example a SYN with no reply, as in a port scan).

- The initiator is the sender of the flow's first packet seen.
- A flow closes after `idle_seconds` without packets; at most `max_open_flows`
  are kept open (the least recently active closes first).
- Payloads are never stored. Non-IP packets (ARP, LLDP ...) are skipped.
- The record offset is the index of the flow's first packet in the file.

Scapy reads capture files in pure Python, so no capture driver is needed (also on Windows).
"""

from __future__ import annotations

import logging
import struct
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from app.schemas.events import NormalizedEvent, RejectedRecord, SkippedRecord, rejection_reason

ParsedRecord = NormalizedEvent | RejectedRecord | SkippedRecord
SWEEP_EVERY = 10_000
TCP_FLAG_LETTERS = (("S", 0x02), ("A", 0x10), ("F", 0x01), ("R", 0x04), ("P", 0x08), ("U", 0x20))


class InvalidCaptureFile(Exception):
    """The file is not a readable PCAP/PCAPNG capture."""


@dataclass
class _Flow:
    first_index: int
    start: float
    last: float
    src: str
    dst: str
    sport: int | None
    dport: int | None
    proto: str
    packets: list[int] = field(default_factory=lambda: [0, 0])  # [initiator->responder, reverse]
    bytes: list[int] = field(default_factory=lambda: [0, 0])  # captured frame bytes
    payload: list[int] = field(default_factory=lambda: [0, 0])  # transport payload bytes (as Zeek and CICFlowMeter)
    flags: list[set[str]] = field(default_factory=lambda: [set(), set()])
    icmp: tuple[int, int] | None = None

    def state(self) -> str | None:
        if self.proto != "tcp":
            return None
        forward, reverse = self.flags
        if "R" in reverse and "A" not in forward:
            return "rejected"          # SYN answered by RST: closed port
        if forward == {"S"} and not reverse:
            return "syn_only"          # no answer: filtered port or scan
        if "S" in forward and "S" in reverse and "A" in forward:
            return "established"
        return "other"

    def to_event(self) -> NormalizedEvent:
        metadata: dict[str, object] = {
            "packets_fwd": self.packets[0], "packets_rev": self.packets[1],
            "bytes_fwd": self.bytes[0], "bytes_rev": self.bytes[1],
            "payload_bytes_fwd": self.payload[0], "payload_bytes_rev": self.payload[1],
            "duration": round(self.last - self.start, 6),
            "last_seen": datetime.fromtimestamp(self.last, tz=timezone.utc).isoformat(),
        }
        if self.proto == "tcp":
            metadata["tcp_flags_fwd"] = "".join(sorted(self.flags[0]))
            metadata["tcp_flags_rev"] = "".join(sorted(self.flags[1]))
            metadata["state"] = self.state()
        if self.icmp is not None:
            metadata["icmp_type"], metadata["icmp_code"] = self.icmp
        return NormalizedEvent(
            event_type="pcap.flow", source_name="pcap",
            timestamp=datetime.fromtimestamp(self.start, tz=timezone.utc),
            source_ip=self.src, destination_ip=self.dst, source_port=self.sport, destination_port=self.dport,
            protocol=self.proto, record_offset=self.first_index, metadata=metadata,
        )


def _flags(value: int) -> set[str]:
    return {letter for letter, bit in TCP_FLAG_LETTERS if value & bit}


def _emit(flow: _Flow) -> ParsedRecord:
    try:
        return flow.to_event()
    except ValidationError as error:
        return RejectedRecord(record_offset=flow.first_index, reason=rejection_reason(error))


def _record_cut_short(reader: object, start: int | None) -> bool:
    """Classic PCAP only: did the last record hold fewer bytes than its header declared?

    Scapy returns such a packet without an error; PCAPNG blocks are checked by Scapy itself.
    """
    from scapy.utils import PcapNgReader
    handle = getattr(reader, "f", None)
    endian = getattr(reader, "endian", None)
    if start is None or handle is None or endian is None or isinstance(reader, PcapNgReader):
        return False
    try:
        end = handle.tell()
        handle.seek(start)
        header = handle.read(16)
        handle.seek(end)
    except (OSError, ValueError):
        return False
    if len(header) < 16:
        return True
    caplen = struct.unpack(endian + "IIII", header)[2]
    return end - start < 16 + caplen


def _position(reader: object) -> int | None:
    handle = getattr(reader, "f", None)
    try:
        return handle.tell() if handle is not None else None
    except (OSError, ValueError):
        return None


def parse_pcap(path: Path, filename: str = "", *, idle_seconds: float = 60.0,
               max_open_flows: int = 200_000) -> Iterator[ParsedRecord]:
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)  # no libpcap warnings for offline reading
    from scapy.error import Scapy_Exception
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.utils import PcapReader

    try:
        reader = PcapReader(str(path))
    except (Scapy_Exception, EOFError, OSError, ValueError) as error:
        raise InvalidCaptureFile(f"not a readable PCAP or PCAPNG file ({type(error).__name__})") from None

    flows: OrderedDict[tuple, _Flow] = OrderedDict()
    index = -1
    try:
        file_size = path.stat().st_size
        while True:
            good_end = _position(reader)  # end of the last complete record
            try:
                packet = reader.read_packet()
            except EOFError:
                # Scapy stops quietly on an incomplete final record; report leftover bytes instead.
                if good_end is not None and good_end < file_size:
                    yield RejectedRecord(record_offset=index + 1, reason="capture ends with an incomplete packet record")
                break
            except (Scapy_Exception, ValueError, TypeError, OSError):
                yield RejectedRecord(record_offset=max(index + 1, 0), reason="truncated or corrupt packet record")
                break
            if packet is None:
                break
            if _record_cut_short(reader, good_end):
                yield RejectedRecord(record_offset=index + 1, reason="capture ends with an incomplete packet record")
                break
            index += 1
            if IP in packet:
                layer, proto_number = packet[IP], packet[IP].proto
            elif IPv6 in packet:
                layer, proto_number = packet[IPv6], packet[IPv6].nh
            else:
                yield SkippedRecord(record_offset=index, reason="non-IP packet")
                continue
            ts = float(packet.time)
            src, dst = str(layer.src), str(layer.dst)
            sport = dport = None
            flags: set[str] = set()
            icmp = None
            if TCP in packet:
                proto, sport, dport = "tcp", int(packet[TCP].sport), int(packet[TCP].dport)
                flags = _flags(int(packet[TCP].flags))
            elif UDP in packet:
                proto, sport, dport = "udp", int(packet[UDP].sport), int(packet[UDP].dport)
            elif ICMP in packet:
                proto, icmp = "icmp", (int(packet[ICMP].type), int(packet[ICMP].code))
            elif proto_number == 58:
                proto = "icmpv6"
            else:
                proto = f"ip-{proto_number}"
            size = len(packet)
            transport = packet[TCP] if TCP in packet else packet[UDP] if UDP in packet else None
            payload = len(transport.payload) if transport is not None else 0

            endpoint_a, endpoint_b = (src, sport), (dst, dport)
            key = (proto, *sorted([endpoint_a, endpoint_b], key=lambda e: (e[0], e[1] or 0)))
            flow = flows.get(key)
            if flow is not None and ts - flow.last > idle_seconds:
                del flows[key]
                yield _emit(flow)
                flow = None
            if flow is None:
                while len(flows) >= max_open_flows:
                    _, oldest = flows.popitem(last=False)
                    yield _emit(oldest)
                flow = flows[key] = _Flow(first_index=index, start=ts, last=ts, src=src, dst=dst,
                                          sport=sport, dport=dport, proto=proto, icmp=icmp)
            else:
                flows.move_to_end(key)
            direction = 0 if (src, sport) == (flow.src, flow.sport) else 1
            flow.packets[direction] += 1
            flow.bytes[direction] += size
            flow.payload[direction] += payload
            flow.flags[direction] |= flags
            flow.last = max(flow.last, ts)

            if index % SWEEP_EVERY == 0:
                for stale_key in [k for k, f in flows.items() if ts - f.last > idle_seconds]:
                    yield _emit(flows.pop(stale_key))
    finally:
        reader.close()
    for flow in sorted(flows.values(), key=lambda f: f.first_index):
        yield _emit(flow)
