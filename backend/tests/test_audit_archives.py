"""Audit archives: streaming verification and crash recovery.

Synthetic archives are built with the same hashing as production, so each
integrity check can be exercised precisely without creating thousands of rows.
"""

from __future__ import annotations

import hashlib
import json
import tracemalloc
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AuditCheckpoint, AuditLog
from app.services import retention as retention_module
from app.services.audit import (
    GENESIS_HASH,
    _canonical,
    append_audit,
    compute_row_hash,
    recover_archive_folder,
    scan_archive_folder,
    verify_archives,
    verify_chain,
)
from app.services.retention import run_retention

NOW = datetime(2027, 6, 1, 12, 0, tzinfo=timezone.utc)
OLD = NOW - timedelta(days=400)
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def build_lines(count: int, first_id: int = 1, first_prev: str = GENESIS_HASH) -> list[dict]:
    records, prev = [], first_prev
    for offset in range(count):
        record = {"id": first_id + offset, "user_id": None, "action": "synthetic.event", "entity_type": None,
                  "entity_id": None, "details": {"n": offset}, "timestamp": (T0 + timedelta(seconds=offset)).isoformat(),
                  "prev_hash": prev}
        timestamp = datetime.fromisoformat(record["timestamp"])
        canonical = _canonical(user_id=None, action=record["action"], entity_type=None, entity_id=None,
                               details=record["details"], timestamp=timestamp)
        record["row_hash"] = prev = compute_row_hash(record["prev_hash"], canonical)
        records.append(record)
    return records


def write_lines(path: Path, lines: list[str]) -> str:
    data = "".join(line + "\n" for line in lines).encode("utf-8")
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def add_checkpoint(db: Session, archive_dir: Path, records: list[dict], name: str = "audit-test.jsonl",
                   raw_lines: list[str] | None = None, **overrides: object) -> AuditCheckpoint:
    archive_dir.mkdir(parents=True, exist_ok=True)
    lines = raw_lines if raw_lines is not None else [json.dumps(r, sort_keys=True) for r in records]
    sha = write_lines(archive_dir / name, lines)
    values = {"archive_file": name, "archive_sha256": sha, "first_archived_id": records[0]["id"],
              "last_archived_id": records[-1]["id"], "row_count": len(records),
              "first_prev_hash": records[0]["prev_hash"], "last_row_hash": records[-1]["row_hash"], **overrides}
    checkpoint = AuditCheckpoint(**values)
    db.add(checkpoint)
    db.flush()
    return checkpoint


def only_reason(db: Session, archive_dir: Path) -> str | None:
    result = verify_archives(db, archive_dir)
    return result.results[0].reason


# --- Streaming verification ---------------------------------------------------


def test_large_archive_verifies_with_bounded_memory(make_settings: Callable[..., Settings], db_session: Session) -> None:
    archive_dir = make_settings().audit_archive_dir
    records = build_lines(30_000)
    add_checkpoint(db_session, archive_dir, records)
    size = (archive_dir / "audit-test.jsonl").stat().st_size
    assert size > 8_000_000  # large enough that loading it whole would show up clearly

    tracemalloc.start()
    result = verify_archives(db_session, archive_dir)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result.ok, result
    assert peak < size / 4, f"peak {peak} bytes for a {size}-byte archive: not streaming"


def test_verification_never_reads_whole_files(
    make_settings: Callable[..., Settings], db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive_dir = make_settings().audit_archive_dir
    add_checkpoint(db_session, archive_dir, build_lines(50))

    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("archive verification must stream, not read whole files")

    monkeypatch.setattr(Path, "read_text", refuse)
    monkeypatch.setattr(Path, "read_bytes", refuse)
    assert verify_archives(db_session, archive_dir).ok


def test_blank_lines_are_tolerated(make_settings: Callable[..., Settings], db_session: Session) -> None:
    archive_dir = make_settings().audit_archive_dir
    records = build_lines(3)
    lines = [json.dumps(records[0], sort_keys=True), "", json.dumps(records[1], sort_keys=True), "  ",
             json.dumps(records[2], sort_keys=True)]
    add_checkpoint(db_session, archive_dir, records, raw_lines=lines)
    assert only_reason(db_session, archive_dir) is None


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("bad_json", "line 2 is not valid JSON"),
        ("missing_field", "line 2 is missing required fields"),
        ("out_of_order", "row 1 is out of id order"),
        ("broken_link", "row 3 does not link to the previous row"),
        ("edited_row", "row 2 content does not match its hash"),
        ("row_count", "row count does not match the checkpoint"),
        ("id_range", "id range does not match the checkpoint"),
        ("last_hash", "last row hash does not match the checkpoint"),
    ],
)
def test_each_integrity_check_is_still_enforced(
    make_settings: Callable[..., Settings], db_session: Session, case: str, expected: str
) -> None:
    """The checkpoint hash is made to match each crafted file, so the specific row check must catch it."""
    archive_dir = make_settings().audit_archive_dir
    records = build_lines(4)
    lines = [json.dumps(r, sort_keys=True) for r in records]
    overrides: dict[str, object] = {}
    if case == "bad_json":
        lines[1] = "{not json"
    elif case == "missing_field":
        lines[1] = json.dumps({k: v for k, v in records[1].items() if k != "prev_hash"})
    elif case == "out_of_order":
        # The id is not part of the row hash, so links and hashes stay valid: only the order check can catch it.
        lines[2] = json.dumps({**records[2], "id": 1}, sort_keys=True)
    elif case == "broken_link":
        del lines[1]
        overrides["row_count"] = 3
    elif case == "edited_row":
        lines[1] = json.dumps({**records[1], "details": {"n": 999}}, sort_keys=True)
    elif case == "row_count":
        overrides["row_count"] = 5
    elif case == "id_range":
        overrides["first_archived_id"] = 2
    elif case == "last_hash":
        overrides["last_row_hash"] = "f" * 64
    add_checkpoint(db_session, archive_dir, records, raw_lines=lines, **overrides)
    assert only_reason(db_session, archive_dir) == expected


def test_hash_mismatch_takes_priority_over_row_errors(make_settings: Callable[..., Settings], db_session: Session) -> None:
    archive_dir = make_settings().audit_archive_dir
    records = build_lines(3)
    add_checkpoint(db_session, archive_dir, records)
    with (archive_dir / "audit-test.jsonl").open("a", encoding="utf-8") as handle:
        handle.write("{garbage appended later\n")
    assert only_reason(db_session, archive_dir) == "archive file hash does not match the checkpoint"


# --- Crash recovery -------------------------------------------------------------


def _all_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file())


def test_crash_after_commit_before_rename_is_finalized(
    make_settings: Callable[..., Settings], db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings()
    append_audit(db_session, action="old", now=OLD)
    db_session.commit()

    def crash(*_: object) -> None:
        raise OSError("simulated power loss before rename")

    monkeypatch.setattr(retention_module, "os", SimpleNamespace(replace=crash))
    report = run_retention(db_session, settings, now=NOW, triggered_by="test")
    assert any("archive finalization pending" in failure for failure in report.failures)
    checkpoint = db_session.scalars(select(AuditCheckpoint)).one()
    assert not (settings.audit_archive_dir / checkpoint.archive_file).exists()
    assert verify_archives(db_session, settings.audit_archive_dir).results[0].reason.startswith(
        "archive was not finalized")
    assert scan_archive_folder(db_session, settings.audit_archive_dir).unfinalized == [checkpoint.archive_file + ".partial"]

    monkeypatch.undo()
    recovery = recover_archive_folder(db_session, settings.audit_archive_dir)
    assert recovery.finalized == [checkpoint.archive_file] and recovery.quarantined == []
    assert verify_archives(db_session, settings.audit_archive_dir).ok
    assert verify_chain(db_session).ok
    assert db_session.scalars(select(AuditLog.action).where(AuditLog.action == "audit.archive_recovery")).one()


def test_next_retention_run_finalizes_automatically(
    make_settings: Callable[..., Settings], db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings()
    append_audit(db_session, action="old", now=OLD)
    db_session.commit()
    monkeypatch.setattr(retention_module, "os", SimpleNamespace(replace=lambda *_: (_ for _ in ()).throw(OSError())))
    run_retention(db_session, settings, now=NOW, triggered_by="test")
    monkeypatch.undo()
    report = run_retention(db_session, settings, now=NOW + timedelta(hours=1), triggered_by="test")
    assert report.archives_finalized == 1 and report.archives_quarantined == 0
    assert verify_archives(db_session, settings.audit_archive_dir).ok


def test_orphans_are_reported_then_quarantined_never_deleted(
    make_settings: Callable[..., Settings], db_session: Session
) -> None:
    archive_dir = make_settings().audit_archive_dir
    records = build_lines(2)
    add_checkpoint(db_session, archive_dir, records, name="audit-committed.jsonl")
    # Left by a hard crash before commit, and an unexplained file.
    write_lines(archive_dir / "audit-uncommitted.jsonl.partial", [json.dumps(r) for r in build_lines(2, 100)])
    write_lines(archive_dir / "stray-notes.jsonl", ["{}"])
    before = {p.name: p.read_bytes() for p in _all_files(archive_dir)}

    scan = scan_archive_folder(db_session, archive_dir)
    assert scan.committed == ["audit-committed.jsonl"]
    assert {o["file"] for o in scan.orphans} == {"audit-uncommitted.jsonl.partial", "stray-notes.jsonl"}

    dry = recover_archive_folder(db_session, archive_dir, dry_run=True)
    assert len(dry.quarantined) == 2 and {p.name for p in _all_files(archive_dir)} == set(before)

    recovery = recover_archive_folder(db_session, archive_dir)
    assert len(recovery.quarantined) == 2 and not recovery.errors
    quarantine = archive_dir / "quarantine"
    moved = [p for p in quarantine.iterdir() if not p.name.endswith(".reason.json")]
    # Nothing deleted: every original byte still exists somewhere under the archive folder.
    contents = {p.read_bytes() for p in _all_files(archive_dir)}
    assert all(data in contents for data in before.values())
    for path in moved:
        sidecar = json.loads(path.with_name(path.name + ".reason.json").read_text(encoding="utf-8"))
        assert sidecar["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert sidecar["original_name"] in {"audit-uncommitted.jsonl.partial", "stray-notes.jsonl"}
    assert verify_archives(db_session, archive_dir).ok  # the committed archive was left in place
    assert scan_archive_folder(db_session, archive_dir).orphans == []


def test_partial_that_does_not_match_its_checkpoint_is_quarantined(
    make_settings: Callable[..., Settings], db_session: Session
) -> None:
    archive_dir = make_settings().audit_archive_dir
    checkpoint = add_checkpoint(db_session, archive_dir, build_lines(2), name="audit-x.jsonl")
    (archive_dir / "audit-x.jsonl").rename(archive_dir / "audit-x.jsonl.partial")
    (archive_dir / "audit-x.jsonl.partial").write_text("tampered\n", encoding="utf-8")
    recovery = recover_archive_folder(db_session, archive_dir)
    assert recovery.finalized == []
    assert recovery.quarantined[0]["reason"] == "partial file does not match its checkpoint hash"
    assert recovery.missing == [checkpoint.archive_file]
    assert verify_archives(db_session, archive_dir).results[0].reason == "archive file is missing"
