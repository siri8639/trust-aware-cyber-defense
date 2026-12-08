"""SYNTHETIC CICFlowMeter-style flows for checking that the evaluation scripts run end to end.

The classes deliberately overlap, so the model makes mistakes and every code path (false alerts, low
confidence, deprioritized alerts) is exercised. Numbers from this data are NOT results: they say nothing
about real traffic, and every output made from it carries a SYNTHETIC banner.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

COLUMNS = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration",
           "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
           "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
           "URG Flag Count", "Label"]
START = datetime(2017, 7, 5, 8, 0)
KINDS = {"BENIGN": 0.70, "PortScan": 0.10, "DoS Hulk": 0.08, "SSH-Patator": 0.07, "DDoS": 0.05}


def _flow(kind: str, rng: np.random.Generator) -> tuple[int, int, float, int, int, int, int, tuple[int, ...]]:
    """(port, protocol, duration s, fwd pkts, bwd pkts, fwd bytes, bwd bytes, flags fin/syn/rst/ack)."""
    if kind == "BENIGN" and rng.random() < 0.08:  # short, unanswered connections that look like a scan
        kind = "_scanlike"
    if kind == "BENIGN":
        fp, bp = rng.integers(2, 40), rng.integers(1, 50)
        return (int(rng.choice([443, 80, 22, 53, 8080])), 6, float(rng.exponential(5)), fp, bp,
                int(fp * rng.integers(40, 400)), int(bp * rng.integers(100, 1400)), (1, 1, 0, 1))
    if kind in ("_scanlike", "PortScan"):
        answered = rng.random() < 0.7
        return (int(rng.integers(1, 1024)), 6, float(rng.exponential(0.05)), int(rng.integers(1, 3)), int(answered),
                0, 0, (0, 1, int(answered), int(answered)))
    if kind in ("DoS Hulk", "DDoS"):
        fp = int(rng.integers(20, 2000 if kind == "DoS Hulk" else 400))
        return (80, 6, float(rng.exponential(30)), fp, int(rng.integers(1, 20)), fp * int(rng.integers(100, 900)),
                int(rng.integers(0, 3000)), (0, 1, 0, 1))
    fp, bp = int(rng.integers(5, 30)), int(rng.integers(5, 30))  # SSH-Patator
    return (22, 6, float(rng.exponential(3)), fp, bp, fp * int(rng.integers(40, 160)), bp * int(rng.integers(40, 200)),
            (1, 1, 0, 1))


def write(path: Path, rows: int = 40_000, seed: int = 7, hours: int = 24) -> Path:
    rng = np.random.default_rng(seed)
    kinds = rng.choice(list(KINDS), size=rows, p=list(KINDS.values()))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        out = csv.writer(handle)
        out.writerow(COLUMNS)
        for i, kind in enumerate(kinds):
            port, proto, dur, fp, bp, fb, bb, (fin, syn, rst, ack) = _flow(str(kind), rng)
            when = START + timedelta(seconds=float(rng.uniform(0, hours * 3600)))
            out.writerow([f"f{i}", "192.168.10.5", 40000 + i % 20000, "192.168.10.50", port, proto,
                          when.strftime("%Y-%m-%d %H:%M:%S"), int(dur * 1_000_000), fp, bp, fb, bb,
                          fin, syn, rst, 0, ack, 0, kind])
    return path
