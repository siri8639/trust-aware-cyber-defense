"""Flow features shared by ML training (CICFlowMeter CSVs) and inference (stored events).

Only features that every supported flow source can provide with the same meaning are
used, so a model trained on CICFlowMeter flows can score PCAP flows and Zeek conn
records:

  destination_port (optional, see below), protocol number, duration (seconds),
  forward/backward packets, forward/backward payload bytes, and whether FIN, SYN,
  RST or ACK was seen; plus ratios derived from those in one function. PSH and URG
  are left out: Zeek's history field cannot report them, and guessing is not allowed.

Design rules applied (Phase 1 design, "Preprocessing and features"): flow id, IP
addresses, timestamp and source port are never features; destination port can be
included or excluded (it can act as a shortcut), and the choice is stored with the
model. An event missing any feature is not scored at all: missing values are never
filled with guesses.

Known differences between sources (documented limitation, measured in Phase 6):
CICFlowMeter ends flows after 120 s, the PCAP parser after 60 s idle; Zeek has its
own timeouts. Zeek conn records give TCP flags only through the optional `history`
field.
"""

from __future__ import annotations

import math
import re
from typing import Any

import numpy as np

FEATURE_SPEC_VERSION = "1"
BASE_FEATURES = ("protocol", "duration", "packets_fwd", "packets_bwd", "payload_bytes_fwd", "payload_bytes_bwd",
                 "flag_fin", "flag_syn", "flag_rst", "flag_ack")
DERIVED_FEATURES = ("packets_per_second", "payload_per_packet_fwd", "payload_per_packet_bwd", "bwd_fwd_packet_ratio")
PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}
FLAGS = ("fin", "syn", "rst", "ack")
CLASSES = ("benign", "ddos", "dos", "port_scan", "brute_force", "sql_injection", "malware", "other")


def feature_names(include_destination_port: bool) -> list[str]:
    return (["destination_port"] if include_destination_port else []) + list(BASE_FEATURES) + list(DERIVED_FEATURES)


def derive(row: dict[str, Any]) -> dict[str, Any]:
    """Ratios computed the same way for training (pandas columns) and inference (single floats)."""
    def ratio(numerator: Any, denominator: Any) -> Any:
        denominator = np.asarray(denominator, dtype=float)
        safe = np.where(denominator > 0, denominator, 1.0)
        return np.where(denominator > 0, np.asarray(numerator, dtype=float) / safe, 0.0)

    duration = np.maximum(np.asarray(row["duration"], dtype=float), 1e-6)
    packets = np.asarray(row["packets_fwd"], dtype=float) + np.asarray(row["packets_bwd"], dtype=float)
    derived = {"packets_per_second": packets / duration,
               "payload_per_packet_fwd": ratio(row["payload_bytes_fwd"], row["packets_fwd"]),
               "payload_per_packet_bwd": ratio(row["payload_bytes_bwd"], row["packets_bwd"]),
               "bwd_fwd_packet_ratio": ratio(row["packets_bwd"], row["packets_fwd"])}
    if all(np.ndim(v) == 0 for v in derived.values()):
        derived = {k: float(v) for k, v in derived.items()}
    return {**row, **derived}


# --- Labels (design: "Project category" table) -----------------------------------------


def _key(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def map_label(label: str) -> str | None:
    """CICIDS2017 label -> project class. None means: drop the row (unknown label or an attempted attack)."""
    key = _key(label)
    if not key or "attempted" in key:
        return None  # DistriNet "... - Attempted" flows: attack attempts without effect; excluded and counted
    if key == "benign":
        return "benign"
    if "ddos" in key:
        return "ddos"
    if key.startswith("dos") or any(k in key for k in ("hulk", "goldeneye", "slowloris", "slowhttptest")):
        return "dos"
    if "portscan" in key:
        return "port_scan"
    if "sqlinjection" in key:
        return "sql_injection"
    if "patator" in key or ("web" in key and "bruteforce" in key):
        return "brute_force"
    if key.startswith("bot"):
        return "malware"
    if any(k in key for k in ("xss", "infiltration", "heartbleed")):
        return "other"
    return None


# --- CICFlowMeter columns ----------------------------------------------------------------

COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "destination_port": ("dstport", "destinationport"),
    "protocol": ("protocol",),
    "timestamp": ("timestamp",),
    "duration_us": ("flowduration",),
    "packets_fwd": ("totalfwdpacket", "totalfwdpackets"),
    "packets_bwd": ("totalbwdpackets", "totalbwdpacket", "totalbackwardpackets"),
    "payload_bytes_fwd": ("totallengthoffwdpacket", "totallengthoffwdpackets", "fwdpacketslengthtotal"),
    "payload_bytes_bwd": ("totallengthofbwdpacket", "totallengthofbwdpackets", "bwdpacketslengthtotal"),
    "label": ("label",),
    **{f"flag_{f}": (f"{f}flagcount",) for f in FLAGS},
}


def resolve_columns(columns: list[str]) -> dict[str, str]:
    """Map our names to the CSV's own column names; raises ValueError naming what is missing."""
    by_key = {_key(c): c for c in columns}
    found, missing = {}, []
    for name, aliases in COLUMN_ALIASES.items():
        match = next((by_key[a] for a in aliases if a in by_key), None)
        if match is None:
            missing.append(name)
        else:
            found[name] = match
    if missing:
        raise ValueError("the CSV lacks required columns: " + ", ".join(missing)
                         + " (use timestamped CICFlowMeter CSVs, e.g. the corrected DistriNet files)")
    return found


# --- Stored events -----------------------------------------------------------------------


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _flags_from_text(forward: str | None, reverse: str | None) -> dict[str, float]:
    seen = (forward or "") + (reverse or "")
    letters = {"fin": "F", "syn": "S", "rst": "R", "ack": "A"}
    return {f"flag_{name}": float(letter in seen) for name, letter in letters.items()}


def _flags_from_zeek_history(history: str) -> dict[str, float]:
    # Zeek history: S syn, H syn-ack, A ack, D data, F fin, R rst (upper = originator, lower = responder).
    lowered = history.lower()
    return {"flag_fin": float("f" in lowered), "flag_syn": float("s" in lowered or "h" in lowered),
            "flag_rst": float("r" in lowered), "flag_ack": float("a" in lowered or "h" in lowered)}


def features_from_event(event_type: str, protocol: str | None, destination_port: int | None,
                        metadata: dict[str, Any], include_destination_port: bool) -> dict[str, float] | None:
    """Features for one stored flow event, or None when any feature is unavailable (the event is not scored)."""
    proto = PROTOCOL_NUMBERS.get((protocol or "").lower())
    if proto is None:
        return None
    if event_type == "pcap.flow":
        values = {"duration": _number(metadata.get("duration")), "packets_fwd": _number(metadata.get("packets_fwd")),
                  "packets_bwd": _number(metadata.get("packets_rev")),
                  "payload_bytes_fwd": _number(metadata.get("payload_bytes_fwd")),
                  "payload_bytes_bwd": _number(metadata.get("payload_bytes_rev"))}
        flags = _flags_from_text(metadata.get("tcp_flags_fwd"), metadata.get("tcp_flags_rev")) if proto == 6 \
            else {f"flag_{f}": 0.0 for f in FLAGS}
    elif event_type == "zeek.conn":
        values = {"duration": _number(metadata.get("duration", 0.0)) if metadata.get("duration") is not None else 0.0,
                  "packets_fwd": _number(metadata.get("orig_pkts")), "packets_bwd": _number(metadata.get("resp_pkts")),
                  "payload_bytes_fwd": _number(metadata.get("orig_bytes")),
                  "payload_bytes_bwd": _number(metadata.get("resp_bytes"))}
        history = metadata.get("history")
        if proto == 6:
            if not isinstance(history, str) or not history:
                return None  # no flag information: not scored
            flags = _flags_from_zeek_history(history)
        else:
            flags = {f"flag_{f}": 0.0 for f in FLAGS}
    else:
        return None
    if any(v is None for v in values.values()):
        return None
    row: dict[str, float] = {"protocol": float(proto), **values, **flags}  # type: ignore[dict-item]
    if include_destination_port:
        if destination_port is None:
            return None
        row["destination_port"] = float(destination_port)
    return derive(row)
