"""Evidence root ids (design: "Evidence roots and consensus").

A root id is a hash of the raw observation an event came from. Consensus counts
roots, not agents or events, so one observation never counts twice.

  - Any event with a full 5-tuple and a start time (PCAP flows, Zeek conn/ssh/http
    records, Suricata flow and http records, structured events):
    "flow|protocol|source|sport|destination|dport|start second". The same
    connection seen in a PCAP and in Zeek logs gets the same root, as long as both
    report the same start second (known limit: a start time that falls on either
    side of a second boundary in two tools gives two roots).
  - Suricata alerts: "suricata-alert|flow_id|signature_id|timestamp" (the alert id).
  - Anything else: the event's own content hash.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

# Zeek application logs leave proto empty; they all ride on TCP.
TCP_APPLICATION_LOGS = ("zeek.ssh", "zeek.http", "zeek.ftp")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def evidence_root_id(*, event_type: str, event_hash: str, timestamp: datetime | None, source_ip: Any,
                     source_port: int | None, destination_ip: Any, destination_port: int | None,
                     protocol: str | None, metadata: dict[str, Any] | None) -> str:
    metadata = metadata or {}
    if event_type == "suricata.alert" and metadata.get("signature_id") is not None and timestamp is not None:
        return _sha(f"suricata-alert|{metadata.get('flow_id')}|{metadata['signature_id']}|{timestamp.isoformat()}")
    if timestamp is not None and None not in (source_ip, destination_ip, source_port, destination_port):
        proto = (protocol or ("tcp" if event_type.startswith(TCP_APPLICATION_LOGS) else "")).lower()
        start = int(timestamp.timestamp())
        return _sha(f"flow|{proto}|{source_ip}|{source_port}|{destination_ip}|{destination_port}|{start}")
    return event_hash
