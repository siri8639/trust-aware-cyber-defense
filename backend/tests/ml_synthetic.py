"""SYNTHETIC flow CSVs in CICFlowMeter format, for testing the ML pipeline's mechanics only.

These rows are generated with clearly separated class distributions. A model trained on
them says nothing about real detection accuracy; tests use them to check loading,
label mapping, cleaning, block splits, calibration, the registry and inference.
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np

DISTRINET_COLUMNS = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration",
                     "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet",
                     "Total Length of Bwd Packet", "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
                     "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "Label"]
ORIGINAL_COLUMNS = ["Flow ID", " Source IP", " Destination Port", " Protocol", " Timestamp", " Flow Duration",
                    " Total Fwd Packets", " Total Backward Packets", "Total Length of Fwd Packets",
                    " Total Length of Bwd Packets", "FIN Flag Count", " SYN Flag Count", " RST Flag Count",
                    " PSH Flag Count", " ACK Flag Count", " URG Flag Count", " Label"]
START = datetime(2017, 7, 5, 8, 0)


def _flow(kind: str, rng: np.random.Generator) -> dict[str, float]:
    if kind == "BENIGN":
        if rng.random() < 0.3:  # DNS over UDP
            return dict(port=53, proto=17, dur=rng.uniform(1e-3, 0.05), fp=1, bp=1, fb=rng.integers(25, 60),
                        bb=rng.integers(50, 300), fin=0, syn=0, rst=0, ack=0)
        fp, bp = rng.integers(4, 40), rng.integers(3, 50)
        return dict(port=rng.choice([443, 80, 8080]), proto=6, dur=rng.uniform(0.05, 30), fp=fp, bp=bp,
                    fb=fp * rng.integers(40, 400), bb=bp * rng.integers(200, 1400), fin=1, syn=1, rst=0, ack=1)
    if kind == "PortScan":
        answered = rng.random() < 0.8
        return dict(port=rng.integers(1, 1024), proto=6, dur=rng.uniform(0, 0.05), fp=1, bp=int(answered), fb=0,
                    bb=0, fin=0, syn=1, rst=int(answered), ack=int(answered))
    if kind == "DoS Hulk":
        fp = rng.integers(200, 2000)
        return dict(port=80, proto=6, dur=rng.uniform(5, 100), fp=fp, bp=rng.integers(1, 5),
                    fb=fp * rng.integers(300, 900), bb=rng.integers(0, 500), fin=0, syn=1, rst=0, ack=1)
    if kind == "SSH-Patator":
        fp, bp = rng.integers(10, 25), rng.integers(10, 25)
        return dict(port=22, proto=6, dur=rng.uniform(1, 6), fp=fp, bp=bp, fb=fp * rng.integers(40, 120),
                    bb=bp * rng.integers(40, 150), fin=1, syn=1, rst=0, ack=1)
    raise ValueError(kind)


def write_csv(path: Path, rows_per_class: int, *, seed: int = 1, hours: int = 8, original_columns: bool = False,
              extras: bool = False) -> Path:
    """Write a synthetic CSV. `extras` adds rows the loader must drop or count: inf, attempted, unknown, duplicates."""
    rng = np.random.default_rng(seed)
    columns = ORIGINAL_COLUMNS if original_columns else DISTRINET_COLUMNS
    rows = []
    for kind in ("BENIGN", "PortScan", "DoS Hulk", "SSH-Patator"):
        for i in range(rows_per_class):
            f = _flow(kind, rng)
            when = START + timedelta(seconds=float(rng.uniform(0, hours * 3600)))
            rows.append((kind, when, f))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)

        def emit(label: str, when: datetime, f: dict[str, float], duration: object | None = None) -> None:
            values = {"port": int(f["port"]), "proto": int(f["proto"]), "ts": when.strftime("%Y-%m-%d %H:%M:%S.%f"),
                      "dur": duration if duration is not None else int(f["dur"] * 1_000_000), "fp": int(f["fp"]),
                      "bp": int(f["bp"]), "fb": int(f["fb"]), "bb": int(f["bb"]), "fin": f["fin"], "syn": f["syn"],
                      "rst": f["rst"], "ack": f["ack"]}
            common = [values["port"], values["proto"], values["ts"], values["dur"], values["fp"], values["bp"],
                      values["fb"], values["bb"], values["fin"], values["syn"], values["rst"], 0, values["ack"], 0,
                      label]
            if original_columns:
                writer.writerow(["id", "172.16.0.1", *common])
            else:
                writer.writerow(["id", "172.16.0.1", 50000, "192.168.10.50", *common])

        for label, when, f in rows:
            emit(label, when, f)
        if extras:
            label, when, f = rows[0]
            emit(label, when, f)                      # exact duplicate
            emit(label, when, f, duration="Infinity")  # infinite value
            emit("DoS Hulk - Attempted", when, f)      # attempted attack
            emit("Something Else", when, f)           # unknown label
    return path
