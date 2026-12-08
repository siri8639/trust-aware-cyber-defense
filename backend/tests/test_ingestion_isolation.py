"""Phase 3.2.3: file checks before parsing, and the isolated, resource-limited parser process."""

from __future__ import annotations

import gzip
import json
import zipfile
from pathlib import Path

import pytest

from app.cli import main as cli_main
from app.collection import samples
from app.collection.file_checks import FileCheckError, check_content, check_extension, display_name
from app.collection.worker import WorkerLimits, run_parser
from app.models.enums import SourceType


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("samples")
    samples.write_all(folder)
    return folder


# --- File checks -------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "expected"), [
    ("../../etc/passwd", "passwd"), ("C:\\Users\\x\\cap.pcap", "cap.pcap"), ("a\x00b\nc.log", "abc.log"),
    ("", None), (None, None), ("x" * 300 + ".log", "x" * 255)])
def test_display_name_strips_paths_and_control_characters(raw: str | None, expected: str | None) -> None:
    assert display_name(raw) == expected


def test_extension_must_fit_the_source_type() -> None:
    assert check_extension(SourceType.PCAP, "Capture.PCAPNG") == ".pcapng"
    assert check_extension(SourceType.ZEEK, "conn.log") == ".log"
    for source_type, name in [(SourceType.PCAP, "x.json"), (SourceType.JSON, "x.log"), (SourceType.JSON, "x"),
                              (SourceType.PCAP, "x.pcap.gz"), (SourceType.ZEEK, "x.exe")]:
        with pytest.raises(FileCheckError):
            check_extension(source_type, name)


def test_sample_files_pass_the_content_checks(sample_dir: Path) -> None:
    check_content(sample_dir / "sample_traffic.pcap", SourceType.PCAP)
    check_content(sample_dir / "conn.log", SourceType.ZEEK)
    check_content(sample_dir / "ssh.json", SourceType.ZEEK)
    check_content(sample_dir / "eve.json", SourceType.SURICATA)
    check_content(sample_dir / "events.json", SourceType.JSON)


def test_content_checks_refuse_mismatches(sample_dir: Path, tmp_path: Path) -> None:
    def refused(data: bytes, source_type: SourceType) -> str:
        path = tmp_path / "f"
        path.write_bytes(data)
        with pytest.raises(FileCheckError) as error:
            check_content(path, source_type)
        return str(error.value)

    assert "empty" in refused(b"", SourceType.JSON)
    assert "gzip" in refused(gzip.compress(b'{"event_type": "x"}'), SourceType.JSON)
    zipped = tmp_path / "z.zip"
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("a.pcap", (sample_dir / "sample_traffic.pcap").read_bytes())
    assert "zip" in refused(zipped.read_bytes(), SourceType.PCAP)
    assert "PCAP" in refused(b"GIF89a....", SourceType.PCAP)
    assert "binary" in refused(b'{"a": "\x00"}', SourceType.SURICATA)
    assert "UTF-8" in refused(b'{"a": "\xff\xfe"}', SourceType.JSON)
    assert "must start with" in refused(b"hello", SourceType.SURICATA)
    assert "must start with" in refused((sample_dir / "conn.log").read_bytes(), SourceType.JSON)


def test_long_text_file_is_not_refused_for_a_character_cut_at_64_kib(tmp_path: Path) -> None:
    path = tmp_path / "e.jsonl"
    line = json.dumps({"event_type": "x", "note": "é" * 100}, ensure_ascii=False) + "\n"
    path.write_text(line * 2000, encoding="utf-8")
    check_content(path, SourceType.JSON)


# --- Isolated worker ---------------------------------------------------------------


def read_output(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_worker_parses_the_sample_in_a_separate_process(sample_dir: Path, tmp_path: Path) -> None:
    out = tmp_path / "out.jsonl"
    result = run_parser("pcap", sample_dir / "sample_traffic.pcap", out, "sample_traffic.pcap", WorkerLimits())
    assert result.status == "ok", result.message
    assert result.summary["accepted"] == 45 and result.summary["skipped_reasons"] == {"non-IP packet": 1}
    lines = read_output(out)
    assert sum("e" in line for line in lines) == 45 and lines[-1] == {"summary": result.summary}


def test_worker_caps_events_and_rejection_samples(tmp_path: Path, sample_dir: Path) -> None:
    result = run_parser("pcap", sample_dir / "sample_traffic.pcap", tmp_path / "a.jsonl", "x",
                        WorkerLimits(max_events=10))
    assert (result.status, result.summary["accepted"], result.summary["truncated"]) == ("ok", 10, True)

    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"event_type": "ok"}\n' + "{nope\n" * 250, encoding="utf-8")  # JSON Lines
    result = run_parser("json", bad, tmp_path / "b.jsonl", "bad.jsonl", WorkerLimits())
    assert result.summary["accepted"] == 1 and result.summary["rejected"] == 250 and result.summary["rejected_reasons"] == {"line is not valid JSON": 250}
    assert sum("r" in line for line in read_output(tmp_path / "b.jsonl")) == 100


def test_worker_reports_an_unreadable_capture(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(b"\xd4\xc3\xb2\xa1")
    result = run_parser("pcap", path, tmp_path / "o.jsonl", "x.pcap", WorkerLimits())
    assert result.status == "invalid_file" and "not a readable PCAP" in (result.message or "")


def test_worker_reports_a_parser_error_without_crashing_the_api(sample_dir: Path, tmp_path: Path) -> None:
    # An unknown source type fails inside the worker; the parent gets a clean "error" result.
    result = run_parser("not-a-type", sample_dir / "events.json", tmp_path / "o.jsonl", "e.json", WorkerLimits())
    assert (result.status, result.message) == ("error", "parser error (ValueError)")


@pytest.fixture(scope="module")
def large_json(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("big") / "big.json"
    with path.open("w", encoding="utf-8") as handle:
        handle.write("[" + ",".join(json.dumps({"event_type": "x", "metadata": {"pad": "y" * 200, "i": i}})
                                    for i in range(400_000)) + "]")
    return path  # about 100 MB; a JSON array is loaded whole, so memory grows quickly


def test_worker_memory_limit(large_json: Path, tmp_path: Path) -> None:
    result = run_parser("json", large_json, tmp_path / "o.jsonl", "big.json", WorkerLimits(memory_mb=300))
    assert result.status == "memory_limit", result


def test_worker_cpu_limit(large_json: Path, tmp_path: Path) -> None:
    result = run_parser("json", large_json, tmp_path / "o.jsonl", "big.json", WorkerLimits(cpu_seconds=1))
    assert result.status == "cpu_limit", result


def test_worker_wall_clock_limit(large_json: Path, tmp_path: Path) -> None:
    result = run_parser("json", large_json, tmp_path / "o.jsonl", "big.json", WorkerLimits(wall_seconds=0.3))
    assert result.status == "timeout", result


def test_make_samples_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["make-samples", "--out", str(tmp_path / "s")]) == 0
    assert sorted(p.name for p in (tmp_path / "s").iterdir()) == [
        "conn.log", "eve.json", "events.json", "sample_traffic.pcap", "ssh.json"]
    assert "conn.log  (43 records)" in capsys.readouterr().out
