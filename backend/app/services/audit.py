"""Hash-chained audit log with verifiable archives.

Every row stores the SHA-256 of the previous row's hash plus its own canonical
content. Changing, inserting or removing a row breaks the chain.

When retention removes old rows, it first writes them to an archive file and
records an AuditCheckpoint (file hash, id range, first prev_hash, last row hash).
The full history then verifies as:
    genesis -> archive 1 -> archive 2 -> ... -> rows still in the database
verify_chain() checks the database part and its link to the newest checkpoint;
verify_archives() checks every archive file and the links between them.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.models import AuditCheckpoint, AuditLog

GENESIS_HASH = "0" * 64
AUDIT_LOCK_KEY = 7_420_031  # arbitrary constant shared by every audit writer
SENSITIVE_KEY_PARTS = ("password", "secret", "token", "api_key", "apikey", "authorization", "cookie")
REDACTED = "***"


def _is_sensitive_key(key: object) -> bool:
    return any(part in str(key).lower() for part in SENSITIVE_KEY_PARTS)


def _redact(value: Any) -> Any:
    """Replace values of sensitive-looking keys, recursively.

    Numbers, booleans and None are kept (a count such as revoked_tokens_deleted
    is not a secret); strings and nested structures under such keys are replaced.
    """
    if isinstance(value, dict):
        return {
            key: REDACTED if _is_sensitive_key(key) and not isinstance(item, (bool, int, float, type(None)))
            else _redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _normalise_details(details: dict[str, Any] | None) -> dict[str, Any]:
    # A JSON round trip makes the stored value and the hashed value identical.
    return json.loads(json.dumps(_redact(details or {}), default=str))


def _canonical(
    *, user_id: int | None, action: str, entity_type: str | None, entity_id: str | None,
    details: dict[str, Any], timestamp: datetime,
) -> str:
    return json.dumps(
        {
            "user_id": user_id,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "details": details,
            "timestamp": timestamp.astimezone(timezone.utc).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_row_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def _row_hash_of(row: AuditLog | dict[str, Any]) -> str:
    get = row.get if isinstance(row, dict) else lambda name: getattr(row, name)
    timestamp = get("timestamp")
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp)
    canonical = _canonical(
        user_id=get("user_id"), action=get("action"), entity_type=get("entity_type"),
        entity_id=get("entity_id"), details=get("details"), timestamp=timestamp,
    )
    return compute_row_hash(get("prev_hash"), canonical)


def chain_anchor(session: Session) -> str:
    """The hash the oldest remaining row must point to: the newest checkpoint's last hash, or genesis."""
    latest = session.scalars(
        select(AuditCheckpoint.last_row_hash).order_by(AuditCheckpoint.id.desc()).limit(1)
    ).first()
    return latest or GENESIS_HASH


def append_audit(
    session: Session,
    *,
    action: str,
    user_id: int | None = None,
    entity_type: str | None = None,
    entity_id: str | int | None = None,
    details: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> AuditLog:
    """Add one audit entry to the session's transaction. The caller commits."""
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})
    previous = session.scalars(select(AuditLog.row_hash).order_by(AuditLog.id.desc()).limit(1)).first()
    # If every row has been archived, continue from the newest checkpoint, not from genesis.
    prev_hash = previous or chain_anchor(session)

    timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    clean_details = _normalise_details(details)
    entity_id_text = None if entity_id is None else str(entity_id)
    canonical = _canonical(
        user_id=user_id, action=action, entity_type=entity_type, entity_id=entity_id_text,
        details=clean_details, timestamp=timestamp,
    )
    row = AuditLog(
        user_id=user_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id_text,
        details=clean_details,
        timestamp=timestamp,
        prev_hash=prev_hash,
        row_hash=compute_row_hash(prev_hash, canonical),
    )
    session.add(row)
    session.flush()
    return row


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    rows_checked: int
    first_broken_id: int | None = None
    reason: str | None = None


def verify_chain(session: Session) -> ChainVerification:
    """Recompute every hash in id order, starting from the checkpoint anchor."""
    expected_prev = chain_anchor(session)
    checked = 0
    rows = session.execute(select(AuditLog).order_by(AuditLog.id)).scalars()
    for row in rows.yield_per(1000):
        checked += 1
        if row.prev_hash != expected_prev:
            reason = ("oldest row does not link to the newest checkpoint" if checked == 1
                      else "prev_hash does not match the previous row")
            return ChainVerification(False, checked, row.id, reason)
        if _row_hash_of(row) != row.row_hash:
            return ChainVerification(False, checked, row.id, "row content does not match its hash")
        expected_prev = row.row_hash
    return ChainVerification(True, checked)


# --- Archives ---------------------------------------------------------------


def archive_record(row: AuditLog) -> dict[str, Any]:
    return {
        "id": row.id, "user_id": row.user_id, "action": row.action, "entity_type": row.entity_type,
        "entity_id": row.entity_id, "details": row.details,
        "timestamp": row.timestamp.astimezone(timezone.utc).isoformat(),
        "prev_hash": row.prev_hash, "row_hash": row.row_hash,
    }


def write_archive(rows: Iterable[AuditLog], path: Path) -> str:
    """Write rows as JSON lines and return the file's SHA-256."""
    digest = hashlib.sha256()
    with path.open("wb") as handle:
        for row in rows:
            line = (json.dumps(archive_record(row), ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
            handle.write(line)
            digest.update(line)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True)
class CheckpointResult:
    checkpoint_id: int
    archive_file: str
    ok: bool
    reason: str | None = None


@dataclass
class ArchiveVerification:
    ok: bool
    checkpoints_checked: int
    results: list[CheckpointResult] = field(default_factory=list)


def _stream_check(path: Path, checkpoint: AuditCheckpoint) -> str | None:
    """Check one archive in a single streaming pass and return the first problem, or None.

    The file is read line by line: memory use does not grow with the archive's
    size. Every byte is hashed even after a row problem is found, so a changed
    file is always reported as a hash mismatch first.
    """
    digest = hashlib.sha256()
    expected_prev = checkpoint.first_prev_hash
    rows = 0
    first_id: int | None = None
    last_id: int | None = None
    problem: str | None = None
    with path.open("rb") as handle:
        for line_number, raw in enumerate(handle, start=1):
            digest.update(raw)
            if problem is not None or not raw.strip():
                continue
            try:
                record = json.loads(raw)
                row_id = int(record["id"])
                if last_id is not None and row_id <= last_id:
                    problem = f"row {row_id} is out of id order"
                elif record["prev_hash"] != expected_prev:
                    problem = f"row {row_id} does not link to the previous row"
                elif _row_hash_of(record) != record["row_hash"]:
                    problem = f"row {row_id} content does not match its hash"
            except (UnicodeDecodeError, json.JSONDecodeError):
                problem = f"line {line_number} is not valid JSON"
            except (KeyError, TypeError, ValueError, AttributeError):
                problem = f"line {line_number} is missing required fields"
            if problem is not None:
                continue
            rows += 1
            first_id = row_id if first_id is None else first_id
            last_id = row_id
            expected_prev = record["row_hash"]

    if digest.hexdigest() != checkpoint.archive_sha256:
        return "archive file hash does not match the checkpoint"
    if problem is not None:
        return problem
    if rows != checkpoint.row_count:
        return "row count does not match the checkpoint"
    if (first_id, last_id) != (checkpoint.first_archived_id, checkpoint.last_archived_id):
        return "id range does not match the checkpoint"
    if expected_prev != checkpoint.last_row_hash:
        return "last row hash does not match the checkpoint"
    return None


def _verify_one(checkpoint: AuditCheckpoint, archive_dir: Path, expected_first_prev: str) -> CheckpointResult:
    def result(reason: str | None) -> CheckpointResult:
        return CheckpointResult(checkpoint.id, checkpoint.archive_file, reason is None, reason)

    if checkpoint.first_prev_hash != expected_first_prev:
        return result("checkpoint does not link to the previous checkpoint")
    path = archive_dir / checkpoint.archive_file
    if not path.is_file():
        if partial_path(path).is_file():
            return result("archive was not finalized; run: python -m app.cli recover-archives")
        return result("archive file is missing")
    return result(_stream_check(path, checkpoint))


def verify_archives(session: Session, archive_dir: Path) -> ArchiveVerification:
    """Verify every archive file against its checkpoint and the checkpoint chain."""
    expected_first_prev = GENESIS_HASH
    report = ArchiveVerification(ok=True, checkpoints_checked=0)
    for checkpoint in session.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.id)):
        outcome = _verify_one(checkpoint, archive_dir, expected_first_prev)
        report.results.append(outcome)
        report.checkpoints_checked += 1
        report.ok = report.ok and outcome.ok
        expected_first_prev = checkpoint.last_row_hash
    return report


# --- Crash recovery for the archive folder ------------------------------------
#
# Retention writes an archive as "<name>.jsonl.partial", commits the checkpoint
# that names "<name>.jsonl", and only then renames the file. A crash can leave:
#   - a .partial whose checkpoint committed  -> safe to finalize (rename)
#   - a .partial with no matching checkpoint -> the run never committed: orphan
#   - any other file no checkpoint names     -> orphan
# Orphans are moved to the quarantine subfolder with a sidecar describing why.
# Nothing in the archive folder is ever deleted automatically.

PARTIAL_SUFFIX = ".partial"
QUARANTINE_DIR = "quarantine"


def partial_path(final: Path) -> Path:
    return final.with_name(final.name + PARTIAL_SUFFIX)


@dataclass
class ArchiveFolderScan:
    committed: list[str] = field(default_factory=list)    # files named by a checkpoint
    unfinalized: list[str] = field(default_factory=list)  # .partial files whose checkpoint committed
    orphans: list[dict[str, str]] = field(default_factory=list)  # {"file", "reason"}
    missing: list[str] = field(default_factory=list)      # checkpoint files with neither file nor .partial


def scan_archive_folder(session: Session, archive_dir: Path) -> ArchiveFolderScan:
    scan = ArchiveFolderScan()
    checkpoints = {cp.archive_file: cp for cp in session.scalars(select(AuditCheckpoint))}
    if archive_dir.is_dir():
        for entry in sorted(archive_dir.iterdir()):
            if not entry.is_file():
                continue  # the quarantine folder and anything else that is not a file
            name = entry.name
            if name in checkpoints:
                scan.committed.append(name)
            elif name.endswith(PARTIAL_SUFFIX) and name[: -len(PARTIAL_SUFFIX)] in checkpoints:
                final_name = name[: -len(PARTIAL_SUFFIX)]
                if (archive_dir / final_name).exists():
                    scan.orphans.append({"file": name, "reason": "leftover partial; the final archive exists"})
                elif sha256_file(entry) == checkpoints[final_name].archive_sha256:
                    scan.unfinalized.append(name)
                else:
                    scan.orphans.append({"file": name, "reason": "partial file does not match its checkpoint hash"})
            elif name.endswith(PARTIAL_SUFFIX):
                scan.orphans.append({"file": name, "reason": "archive from a run that never committed"})
            else:
                scan.orphans.append({"file": name, "reason": "no checkpoint references this file"})
    finalizable = {name[: -len(PARTIAL_SUFFIX)] for name in scan.unfinalized}
    scan.missing = sorted(name for name in checkpoints
                          if name not in scan.committed and name not in finalizable)
    return scan


def quarantine_file(archive_dir: Path, path: Path, reason: str, now: datetime | None = None) -> Path:
    """Move a file into the quarantine folder (same volume, so a rename) with a reason sidecar."""
    now = now or datetime.now(timezone.utc)
    folder = archive_dir / QUARANTINE_DIR
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{now:%Y%m%dT%H%M%S%fZ}-{path.name}"
    counter = 1
    while target.exists():
        target = folder / f"{now:%Y%m%dT%H%M%S%fZ}-{counter}-{path.name}"
        counter += 1
    size, file_hash = path.stat().st_size, sha256_file(path)
    os.replace(path, target)
    sidecar = target.with_name(target.name + ".reason.json")
    sidecar.write_text(json.dumps({
        "original_name": path.name, "reason": reason, "sha256": file_hash, "size_bytes": size,
        "quarantined_at": now.isoformat(),
        "note": "Quarantined automatically, never deleted. Review before removing by hand.",
    }, indent=2), encoding="utf-8")
    return target


@dataclass
class ArchiveRecovery:
    dry_run: bool
    finalized: list[str] = field(default_factory=list)
    quarantined: list[dict[str, str]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def recover_archive_folder(
    session: Session, archive_dir: Path, *, dry_run: bool = False, now: datetime | None = None
) -> ArchiveRecovery:
    """Finalize committed archives left as .partial and quarantine orphans.

    Records an audit entry when it changes anything; the caller commits.
    """
    scan = scan_archive_folder(session, archive_dir)
    recovery = ArchiveRecovery(dry_run=dry_run, missing=scan.missing)
    for name in scan.unfinalized:
        final = archive_dir / name[: -len(PARTIAL_SUFFIX)]
        if not dry_run:
            try:
                os.replace(archive_dir / name, final)
            except OSError as error:
                recovery.errors.append(f"{name}: {type(error).__name__}")
                continue
        recovery.finalized.append(final.name)
    for orphan in scan.orphans:
        entry = {"file": orphan["file"], "reason": orphan["reason"]}
        if not dry_run:
            try:
                entry["moved_to"] = quarantine_file(archive_dir, archive_dir / orphan["file"], orphan["reason"], now).name
            except OSError as error:
                recovery.errors.append(f"{orphan['file']}: {type(error).__name__}")
                continue
        recovery.quarantined.append(entry)
    if not dry_run and (recovery.finalized or recovery.quarantined):
        append_audit(session, action="audit.archive_recovery", now=now, details={
            "finalized": recovery.finalized, "quarantined": recovery.quarantined, "missing": recovery.missing,
        })
    return recovery
