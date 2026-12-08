"""Synthetic demonstration data for every supported input format.

Everything here is generated, not captured: documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) play the outside world and
10.0.0.0/24 the inside. When uploaded, these files must be marked with data
mode "demo". The same scenario appears in each format:

- normal web traffic from 10.0.0.5 to 192.0.2.10:443
- a SYN port scan from 203.0.113.7 against 10.0.0.20, ports 20-49
- repeated SSH logins from 198.51.100.23 to 10.0.0.22:22
- one DNS lookup, one ARP packet (skipped) and one ICMP echo

Regenerate the files in datasets/sample_logs with: python -m app.cli make-samples
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_TIME = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
SCAN_PORTS = range(20, 50)
SSH_ATTEMPTS = 12


def _ts(seconds: float) -> float:
    return (BASE_TIME + timedelta(seconds=seconds)).timestamp()


def write_pcap(path: Path) -> int:
    """Write the scenario as a PCAP file; returns the number of packets."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.l2 import ARP, Ether
    from scapy.utils import wrpcap

    packets = []

    def add(packet, seconds: float) -> None:  # noqa: ANN001
        packet.time = _ts(seconds)
        packets.append(packet)

    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    # Normal HTTPS session: handshake, data both ways, FIN.
    c, s = "10.0.0.5", "192.0.2.10"
    add(eth / IP(src=c, dst=s) / TCP(sport=51000, dport=443, flags="S", seq=1), 0.0)
    add(eth / IP(src=s, dst=c) / TCP(sport=443, dport=51000, flags="SA", seq=100, ack=2), 0.01)
    add(eth / IP(src=c, dst=s) / TCP(sport=51000, dport=443, flags="A", seq=2, ack=101), 0.02)
    add(eth / IP(src=c, dst=s) / TCP(sport=51000, dport=443, flags="PA") / (b"\x16" * 300), 0.03)
    add(eth / IP(src=s, dst=c) / TCP(sport=443, dport=51000, flags="PA") / (b"\x17" * 1200), 0.05)
    add(eth / IP(src=c, dst=s) / TCP(sport=51000, dport=443, flags="FA"), 0.2)
    add(eth / IP(src=s, dst=c) / TCP(sport=443, dport=51000, flags="FA"), 0.21)
    # Port scan: SYN to each port; closed ports answer RST, two ports never answer.
    for i, port in enumerate(SCAN_PORTS):
        add(eth / IP(src="203.0.113.7", dst="10.0.0.20") / TCP(sport=40000 + i, dport=port, flags="S"), 10 + i * 0.05)
        if port not in (22, 23):
            add(eth / IP(src="10.0.0.20", dst="203.0.113.7") / TCP(sport=port, dport=40000 + i, flags="RA"),
                10 + i * 0.05 + 0.001)
    # SSH brute force: many short connections to port 22.
    for i in range(SSH_ATTEMPTS):
        sport, t = 52000 + i, 20 + i * 2
        add(eth / IP(src="198.51.100.23", dst="10.0.0.22") / TCP(sport=sport, dport=22, flags="S"), t)
        add(eth / IP(src="10.0.0.22", dst="198.51.100.23") / TCP(sport=22, dport=sport, flags="SA"), t + 0.01)
        add(eth / IP(src="198.51.100.23", dst="10.0.0.22") / TCP(sport=sport, dport=22, flags="A"), t + 0.02)
        add(eth / IP(src="198.51.100.23", dst="10.0.0.22") / TCP(sport=sport, dport=22, flags="FA"), t + 0.5)
    # DNS, ARP (non-IP, skipped) and ICMP echo.
    add(eth / IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=53000, dport=53) / DNS(qd=DNSQR(qname="example.org")), 50)
    add(Ether(src="02:00:00:00:00:03", dst="ff:ff:ff:ff:ff:ff") / ARP(psrc="10.0.0.1", pdst="10.0.0.5"), 51)
    add(eth / IP(src="10.0.0.5", dst="192.0.2.10") / ICMP(type=8, code=0), 52)
    wrpcap(str(path), packets)
    return len(packets)


def write_zeek_conn_tsv(path: Path) -> int:
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
              "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "resp_pkts"]
    types = ["time", "string", "addr", "port", "addr", "port", "enum", "string", "interval", "count", "count",
             "string", "count", "count"]
    rows = [[f"{_ts(0):.6f}", "CnormalA1", "10.0.0.5", "51000", "192.0.2.10", "443", "tcp", "ssl", "0.210000",
             "300", "1200", "SF", "5", "3"]]
    for i, port in enumerate(SCAN_PORTS):
        state = "S0" if port in (22, 23) else "REJ"
        rows.append([f"{_ts(10 + i * 0.05):.6f}", f"Cscan{i:03d}", "203.0.113.7", str(40000 + i), "10.0.0.20",
                     str(port), "tcp", "-", "-", "0", "0", state, "1", "0" if state == "S0" else "1"])
    for i in range(SSH_ATTEMPTS):
        rows.append([f"{_ts(20 + i * 2):.6f}", f"Cssh{i:03d}", "198.51.100.23", str(52000 + i), "10.0.0.22", "22",
                     "tcp", "ssh", "0.500000", "0", "0", "SF", "3", "1"])
    lines = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\tconn",
             "#open\t2026-11-30-10-00-00", "#fields\t" + "\t".join(fields), "#types\t" + "\t".join(types),
             *("\t".join(row) for row in rows), "#close\t2026-11-30-11-00-00"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(rows)


def write_zeek_ssh_json(path: Path) -> int:
    with path.open("w", encoding="utf-8") as handle:
        for i in range(SSH_ATTEMPTS):
            handle.write(json.dumps({
                "ts": _ts(20 + i * 2), "uid": f"Cssh{i:03d}", "id.orig_h": "198.51.100.23", "id.orig_p": 52000 + i,
                "id.resp_h": "10.0.0.22", "id.resp_p": 22, "version": 2, "auth_success": i == SSH_ATTEMPTS - 1,
                "auth_attempts": 3, "direction": "INBOUND", "client": "SSH-2.0-libssh_0.9.6",
                "server": "SSH-2.0-OpenSSH_9.6"}) + "\n")
    return SSH_ATTEMPTS


def write_suricata_eve(path: Path) -> int:
    def stamp(seconds: float) -> str:
        return (BASE_TIME + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")

    records = [{"timestamp": stamp(70), "event_type": "stats", "stats": {"uptime": 60}}]
    for i in range(3):
        records.append({
            "timestamp": stamp(10 + i), "flow_id": 1000 + i, "event_type": "alert", "src_ip": "203.0.113.7",
            "src_port": 40000 + i, "dest_ip": "10.0.0.20", "dest_port": 20 + i, "proto": "TCP",
            "alert": {"action": "allowed", "gid": 1, "signature_id": 2010937, "rev": 3,
                      "signature": "ET SCAN Suspicious inbound to mySQL port 3306", "category": "Attempted Information Leak",
                      "severity": 2},
            "payload": "", "payload_printable": ""})
    records.append({
        "timestamp": stamp(60), "flow_id": 2000, "event_type": "http", "src_ip": "10.0.0.5", "src_port": 51100,
        "dest_ip": "192.0.2.10", "dest_port": 80, "proto": "TCP",
        "http": {"hostname": "app.example.test", "url": "/login?user=admin&password=Summer2026", "http_method": "POST",
                 "status": 401, "http_user_agent": "curl/8.5", "length": 12,
                 "request_headers": [{"name": "Cookie", "value": "session=abc123"}]}})
    records.append({
        "timestamp": stamp(61), "flow_id": 2001, "event_type": "alert", "src_ip": "203.0.113.50", "src_port": 41000,
        "dest_ip": "10.0.0.30", "dest_port": 80, "proto": "TCP",
        "alert": {"action": "allowed", "gid": 1, "signature_id": 2006445, "rev": 14,
                  "signature": "ET WEB_SERVER Possible SQL Injection Attempt SELECT FROM", "category": "Web Application Attack",
                  "severity": 1},
        "payload_printable": "GET /items?id=1 UNION SELECT username,password FROM users-- HTTP/1.1"})
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")
    return len(records)


def write_json_events(path: Path) -> int:
    events = [{"timestamp": (BASE_TIME + timedelta(seconds=20 + i * 2)).isoformat(), "event_type": "auth_failure",
               "source_ip": "198.51.100.23", "destination_ip": "10.0.0.22", "destination_port": 22, "protocol": "tcp",
               "metadata": {"service": "ssh", "username": "root"}} for i in range(5)]
    events.append({"event_type": "auth_success", "source_ip": "10.0.0.8", "destination_ip": "10.0.0.22",
                    "metadata": {"service": "ssh", "note": "no timestamp in source"}})
    path.write_text(json.dumps({"events": events}, indent=2), encoding="utf-8")
    return len(events)


def write_all(folder: Path) -> dict[str, int]:
    folder.mkdir(parents=True, exist_ok=True)
    return {
        "sample_traffic.pcap": write_pcap(folder / "sample_traffic.pcap"),
        "conn.log": write_zeek_conn_tsv(folder / "conn.log"),
        "ssh.json": write_zeek_ssh_json(folder / "ssh.json"),
        "eve.json": write_suricata_eve(folder / "eve.json"),
        "events.json": write_json_events(folder / "events.json"),
    }
