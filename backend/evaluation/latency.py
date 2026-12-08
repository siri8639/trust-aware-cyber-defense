"""Phase 6 latency and throughput (design: "Metrics" > Latency: per-agent and end-to-end p50 and p95,
throughput in events per second, peak memory; intel in mock mode to remove network delay).

    python -m evaluation.latency --database tacd_bench --repetitions 5 --flows 5000 --out results/latency

It creates the named PostgreSQL database (it refuses one that already exists), migrates it, and drives the real
API in-process: upload a PCAP, wait for collection, run the seven-agent workflow, and read each agent's stored
duration. Each repetition uploads newly generated traffic (background flows plus port scans from several
sources), because identical files are de-duplicated. Event times are set to the last few minutes, so freshness is
realistic. PCAP flows carry no login outcome, so the brute-force rule (which needs auth logs) does not fire here. The database is left in place for inspection; drop it with
`DROP DATABASE <name>` when you no longer need it. Numbers describe the machine they ran on.
"""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np

try:
    import resource  # not on Windows
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

API = "/api/v1"


def write_traffic(path: Path, flows: int, seed: int, scanners: int = 10) -> int:
    """A PCAP with `flows` normal TCP sessions and `scanners` port scans, unique per seed."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    rng = np.random.default_rng(seed)
    start = datetime.now(timezone.utc) - timedelta(minutes=15)
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packets = []

    def add(packet: Any, seconds: float) -> None:
        packet.time = (start + timedelta(seconds=seconds)).timestamp()
        packets.append(packet)

    for i in range(flows):
        client, server = f"10.{20 + seed % 200}.{i // 250 % 250}.{i % 250 + 1}", f"192.0.2.{rng.integers(1, 250)}"
        sport, t = int(rng.integers(30000, 60000)), float(rng.uniform(0, 600))
        add(eth / IP(src=client, dst=server) / TCP(sport=sport, dport=443, flags="S"), t)
        add(eth / IP(src=server, dst=client) / TCP(sport=443, dport=sport, flags="SA"), t + 0.01)
        add(eth / IP(src=client, dst=server) / TCP(sport=sport, dport=443, flags="PA") / (b"\x16" * 200), t + 0.02)
        add(eth / IP(src=server, dst=client) / TCP(sport=443, dport=sport, flags="FA") / (b"\x17" * 900), t + 0.2)
    for k in range(scanners):
        scanner, victim = f"203.0.{113 + k}.{seed % 250 + 1}", f"10.0.{seed % 250}.{20 + k}"
        for i, port in enumerate(range(20, 50)):
            t = 300 + k * 10 + i * 0.05
            add(eth / IP(src=scanner, dst=victim) / TCP(sport=40000 + i, dport=port, flags="S"), t)
            add(eth / IP(src=victim, dst=scanner) / TCP(sport=port, dport=40000 + i, flags="RA"), t + 0.001)
    packets.sort(key=lambda p: p.time)
    wrpcap(str(path), packets)
    return len(packets)


def percentiles(values: list[float]) -> dict[str, float | int | None]:
    if not values:
        return {"n": 0, "p50": None, "p95": None, "max": None}
    return {"n": len(values), "p50": round(float(np.percentile(values, 50)), 1),
            "p95": round(float(np.percentile(values, 95)), 1), "max": round(float(max(values)), 1)}


def peak_memory_mb() -> dict[str, float | None]:
    if resource is None:
        return {"api_process": None, "note": "not measured: the resource module is not available on Windows"}
    scale = 1 / 1024 if sys.platform != "darwin" else 1 / (1024 * 1024)  # Linux reports KiB, macOS bytes
    # Parser workers are not reported: on Linux a spawned child's peak RSS starts from its parent's, so
    # RUSAGE_CHILDREN repeats the API figure instead of measuring the worker.
    return {"api_process": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * scale, 1)}


def prepare_database(name: str, reuse: bool) -> Any:
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    from app.config import load_settings
    from app.core.security import hash_password
    from app.database import build_engine, build_session_factory
    from app.models import User
    from app.models.enums import UserRole
    from app.services.db_roles import provision_app_role

    settings = load_settings()
    admin = create_engine(settings.database_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        exists = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n"), {"n": name}).first()
        if exists and not reuse:
            raise SystemExit(f"database {name} already exists; choose another --database name or pass --reuse")
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    engine = build_engine(settings, database=name)
    with engine.begin() as conn:
        config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        config.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "migrations"))
        config.attributes["connection"], config.attributes["configure_logger"] = conn, False
        command.upgrade(config, "head")
    if settings.uses_app_role:
        with engine.begin() as conn:
            provision_app_role(conn, role=settings.postgres_app_user, database=name,
                               password=settings.postgres_app_password.get_secret_value())
    password = secrets.token_urlsafe(18)
    username = f"bench_{secrets.token_hex(3)}"
    with build_session_factory(engine)() as session:
        session.add(User(username=username, email=f"{username}@example.test", role=UserRole.ANALYST,
                         password_hash=hash_password(password)))
        session.commit()
    engine.dispose()
    return settings, username, password


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m evaluation.latency", description=__doc__.split("\n")[0])
    parser.add_argument("--database", default="tacd_bench")
    parser.add_argument("--reuse", action="store_true", help="use an existing benchmark database")
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--flows", type=int, default=5000, help="background TCP sessions per upload")
    parser.add_argument("--scanners", type=int, default=10, help="port-scan sources per upload (one alert each)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    from fastapi.testclient import TestClient

    from app.main import create_app

    settings, username, password = prepare_database(args.database, args.reuse)
    work = Path(tempfile.mkdtemp(prefix="tacd-bench-"))
    settings = settings.model_copy(update={
        "postgres_db": args.database, "upload_dir": work / "uploads", "report_dir": work / "reports",
        "kb_dir": work / "kb", "chroma_mode": "embedded", "chroma_path": work / "chroma", "embedding_model": "hashing",
        "intel_live_enabled": False, "uploads_per_user_per_hour": 10_000, "response_executor": "none"})
    runs, agent_ms = [], {}
    with TestClient(create_app(settings)) as client:
        token = client.post(f"{API}/auth/login", data={"username": username, "password": password}).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        for rep in range(args.repetitions):
            pcap = work / f"traffic_{rep}.pcap"
            packets = write_traffic(pcap, args.flows, seed=rep + 1, scanners=args.scanners)
            t0 = time.perf_counter()
            upload = client.post(f"{API}/events/upload", content=pcap.read_bytes(),
                                 params={"source_type": "pcap", "filename": pcap.name, "data_mode": "demo"},
                                 headers={**headers, "Content-Type": "application/octet-stream"})
            if upload.status_code != 202:
                raise SystemExit(f"upload failed: {upload.status_code} {upload.text[:300]}")
            job_id = upload.json()["job"]["id"]
            while True:
                job = client.get(f"{API}/events/jobs/{job_id}", headers=headers).json()
                if job["status"] not in ("pending", "processing"):
                    break
                time.sleep(0.02)
            t1 = time.perf_counter()
            if job["status"] != "completed":
                raise SystemExit(f"collection failed: {json.dumps(job)[:500]}")
            summary = client.post(f"{API}/workflow/run", json={"data_mode": "demo", "job_ids": [job_id]},
                                  headers=headers).json()
            t2 = time.perf_counter()
            detail = client.get(f"{API}/workflow/executions/{summary['execution_id']}", headers=headers).json()
            for record in detail["agents"]:
                if record.get("duration_ms") is not None:
                    agent_ms.setdefault(record["agent"], []).append(float(record["duration_ms"]))
            runs.append({"packets": packets, "events": job["accepted_count"], "alerts": len(summary["alerts"]),
                         "collection_s": round(t1 - t0, 3), "workflow_s": round(t2 - t1, 3),
                         "end_to_end_s": round(t2 - t0, 3),
                         "decisions": sorted(a["decision"]["rule_id"] for a in summary["alerts"] if a["decision"])})
            print(f"repetition {rep + 1}: {runs[-1]}", file=sys.stderr)

    events = sum(r["events"] for r in runs)
    result = {
        "measured_at": datetime.now(timezone.utc).isoformat(), "machine": {
            "platform": platform.platform(), "python": platform.python_version(), "processor": platform.processor() or None},
        "settings": {"repetitions": args.repetitions, "background_flows": args.flows, "scanners": args.scanners, "intel": "mock (live disabled)",
                     "neo4j": "as configured (degraded mode if unreachable)", "chroma": "embedded, hashing embeddings",
                     "path": "in-process API (TestClient): includes request handling, excludes network"},
        "runs": runs,
        "per_agent_ms": {name: percentiles(v) for name, v in sorted(agent_ms.items())},
        "end_to_end_s": percentiles([r["end_to_end_s"] for r in runs]),
        "collection_s": percentiles([r["collection_s"] for r in runs]),
        "workflow_s": percentiles([r["workflow_s"] for r in runs]),
        "throughput": {"events_per_second_collection": round(events / sum(r["collection_s"] for r in runs), 1),
                       "events_per_second_end_to_end": round(events / sum(r["end_to_end_s"] for r in runs), 1)},
        "peak_memory_mb": peak_memory_mb(),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "latency.json").write_text(json.dumps(result, indent=1))
    print(json.dumps({k: result[k] for k in ("per_agent_ms", "end_to_end_s", "throughput", "peak_memory_mb")}, indent=1))
    print(f"\nwritten: {args.out / 'latency.json'} (database {args.database} kept; uploads in {work})")


if __name__ == "__main__":
    main()
