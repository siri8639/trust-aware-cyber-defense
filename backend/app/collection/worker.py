"""Runs a parser in a separate, limited process (design: Threat model, "Malicious or malformed uploads").

The parent never parses untrusted files itself. It starts a fresh Python
process ("spawn", the same on Windows and Linux) that:
  - applies a CPU-time and a memory limit to itself;
  - parses the file and writes results as JSON Lines to an output file;
  - never runs shell commands or anything taken from the file.
The parent also enforces a wall-clock limit and kills the process if it runs over.

How the limits are enforced:
  - Linux and macOS: resource.setrlimit (RLIMIT_AS for memory, RLIMIT_CPU for CPU)
    plus the watchdog below.
  - Windows (no setrlimit): a watchdog thread in the worker checks its own
    working-set size (via the Win32 API) and CPU time every 0.2 s and exits the
    process when a limit is passed.
Output lines: {"e": event} | {"r": [offset, reason]} (first 100 only) | {"summary": {...}}.
The parent re-validates every event: worker output is treated as untrusted too.
"""

from __future__ import annotations

import json
import multiprocessing
import os
import sys
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

EXIT_OK, EXIT_ERROR, EXIT_INVALID_FILE, EXIT_CPU, EXIT_MEMORY = 0, 2, 3, 86, 87
MAX_REJECTION_SAMPLES = 100
WATCHDOG_INTERVAL = 0.2


@dataclass(frozen=True)
class WorkerLimits:
    cpu_seconds: int = 120
    memory_mb: int = 1024
    wall_seconds: float = 240.0
    max_events: int = 2_000_000
    pcap_idle_seconds: float = 60.0
    pcap_max_open_flows: int = 200_000


@dataclass
class WorkerResult:
    status: str  # ok | invalid_file | timeout | cpu_limit | memory_limit | crashed | error
    message: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)


# --- Child side ------------------------------------------------------------------


def _memory_bytes() -> int:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
        return int(counters.WorkingSetSize)
    with open("/proc/self/statm", encoding="ascii") as handle:  # Linux; macOS relies on RLIMIT_AS
        return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")


def _watchdog(limits: WorkerLimits) -> None:
    memory_limit = limits.memory_mb * 1024 * 1024
    while True:
        time.sleep(WATCHDOG_INTERVAL)
        if time.process_time() > limits.cpu_seconds:
            os._exit(EXIT_CPU)
        try:
            if _memory_bytes() > memory_limit:
                os._exit(EXIT_MEMORY)
        except OSError:
            pass


def _apply_limits(limits: WorkerLimits) -> None:
    if sys.platform != "win32":
        import resource
        memory = limits.memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds + 5))
    if sys.platform == "win32" or os.path.exists("/proc/self/statm"):
        threading.Thread(target=_watchdog, args=(limits,), daemon=True).start()


def _child(source_type: str, input_path: str, output_path: str, filename: str, limits_dict: dict) -> None:
    limits = WorkerLimits(**limits_dict)
    try:
        _apply_limits(limits)
        from app.collection.parsing import parse_file
        from app.collection.pcap import InvalidCaptureFile
        from app.models.enums import SourceType
        from app.schemas.events import NormalizedEvent, RejectedRecord
    except MemoryError:
        os._exit(EXIT_MEMORY)

    accepted = rejected = skipped = 0
    rejected_reasons: Counter[str] = Counter()
    skipped_reasons: Counter[str] = Counter()
    truncated = False
    started = time.perf_counter()
    try:
        with open(output_path, "w", encoding="utf-8") as out:
            records = parse_file(SourceType(source_type), Path(input_path), filename,
                                 pcap_idle_seconds=limits.pcap_idle_seconds,
                                 pcap_max_open_flows=limits.pcap_max_open_flows)
            for record in records:
                if isinstance(record, NormalizedEvent):
                    if accepted >= limits.max_events:
                        truncated = True
                        break
                    accepted += 1
                    out.write(json.dumps({"e": record.model_dump(mode="json")}, ensure_ascii=False) + "\n")
                elif isinstance(record, RejectedRecord):
                    rejected += 1
                    rejected_reasons[record.reason] += 1
                    if rejected <= MAX_REJECTION_SAMPLES:
                        out.write(json.dumps({"r": [record.record_offset, record.reason]}) + "\n")
                else:
                    skipped += 1
                    skipped_reasons[record.reason] += 1
            out.write(json.dumps({"summary": {
                "accepted": accepted, "rejected": rejected, "skipped": skipped, "truncated": truncated,
                "rejected_reasons": dict(rejected_reasons.most_common(20)),
                "skipped_reasons": dict(skipped_reasons.most_common(20)),
                "parse_seconds": round(time.perf_counter() - started, 3)}}) + "\n")
    except InvalidCaptureFile as error:
        _write_fatal(output_path, str(error))
        os._exit(EXIT_INVALID_FILE)
    except MemoryError:
        os._exit(EXIT_MEMORY)
    except Exception as error:  # noqa: BLE001 - reported to the parent as a failed job
        _write_fatal(output_path, f"parser error ({type(error).__name__})")
        os._exit(EXIT_ERROR)
    os._exit(EXIT_OK)


def _write_fatal(output_path: str, message: str) -> None:
    with open(output_path, "a", encoding="utf-8") as out:
        out.write(json.dumps({"fatal": message}) + "\n")


# --- Parent side -----------------------------------------------------------------


def _last_line(path: Path) -> dict[str, Any]:
    if not path.exists() or path.stat().st_size == 0:
        return {}
    with path.open("rb") as handle:
        handle.seek(max(0, path.stat().st_size - 65_536))
        tail = handle.read().splitlines()
    try:
        return json.loads(tail[-1]) if tail else {}
    except json.JSONDecodeError:
        return {}


def run_parser(source_type: str, input_path: Path, output_path: Path, filename: str,
               limits: WorkerLimits) -> WorkerResult:
    context = multiprocessing.get_context("spawn")
    process = context.Process(target=_child, daemon=True,
                              args=(source_type, str(input_path), str(output_path), filename, asdict(limits)))
    process.start()
    process.join(limits.wall_seconds)
    if process.is_alive():
        process.terminate()
        process.join(5)
        if process.is_alive():
            process.kill()
            process.join(5)
        return WorkerResult("timeout", f"parsing took longer than {limits.wall_seconds:g} s and was stopped")

    last = _last_line(output_path)
    code = process.exitcode
    if code == EXIT_OK and "summary" in last:
        return WorkerResult("ok", summary=last["summary"])
    if code == EXIT_INVALID_FILE:
        return WorkerResult("invalid_file", last.get("fatal", "invalid file"))
    if code == EXIT_MEMORY or code == -9:
        return WorkerResult("memory_limit", f"parsing exceeded the {limits.memory_mb} MB memory limit")
    if code == EXIT_CPU or code == -24:  # -24: SIGXCPU from RLIMIT_CPU
        return WorkerResult("cpu_limit", f"parsing exceeded the {limits.cpu_seconds} s CPU limit")
    if code == EXIT_ERROR:
        return WorkerResult("error", last.get("fatal", "parser error"))
    return WorkerResult("crashed", f"the parser process stopped unexpectedly (exit code {code})")
