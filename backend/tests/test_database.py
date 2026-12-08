"""Schema, migration and audit-log tests against a real PostgreSQL database."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from alembic import command
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy import Engine, func, inspect, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import build_engine
from app.models import AuditCheckpoint, AuditLog, Base, NetworkEvent, RetentionRun, TrustEvaluation, User
from app.models.enums import DataMode, RetentionRunStatus, UserRole
from app.services.audit import GENESIS_HASH, append_audit, verify_chain
from tests.conftest import alembic_config


def test_migration_creates_every_model_table(db_engine: Engine) -> None:
    tables = set(inspect(db_engine).get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)
    assert len(tables) == 22  # 19 from migration 0001, 3 from 0002


def test_models_and_migration_do_not_drift(db_engine: Engine) -> None:
    """Fails if a model changed without a matching migration."""
    with db_engine.connect() as conn:
        command.check(alembic_config(conn))


def _user(username: str = "alice") -> User:
    return User(username=username, email=f"{username}@example.test", password_hash="x", role=UserRole.ANALYST)


def test_constraints_reject_invalid_rows(db_session: Session) -> None:
    db_session.add(_user("bob"))
    db_session.flush()
    with pytest.raises(IntegrityError), db_session.begin_nested():
        db_session.add(_user("bob"))  # duplicate username
        db_session.flush()
    with pytest.raises(IntegrityError), db_session.begin_nested():
        db_session.add(
            NetworkEvent(
                event_hash="a" * 64, original_time_present=False, collected_at=datetime.now(timezone.utc),
                source_port=70000, event_type="conn", source_name="test", data_mode=DataMode.DEMO,
            )
        )
        db_session.flush()
    with pytest.raises(DBAPIError), db_session.begin_nested():
        db_session.execute(
            text("INSERT INTO users (username, email, password_hash, role) VALUES ('carol','c@x.test','x','root')")
        )


def test_trust_evaluation_ranges_are_enforced(db_session: Session) -> None:
    columns = {column.name for column in TrustEvaluation.__table__.columns}
    assert "historical_detector_precision" in columns
    assert "historical_accuracy" not in columns
    constraints = {c.name for c in TrustEvaluation.__table__.constraints if c.name}
    assert "ck_trust_evaluations_score_range" in constraints
    assert "ck_trust_evaluations_coverage_range" in constraints


def test_audit_chain_appends_and_verifies(db_session: Session) -> None:
    first = append_audit(db_session, action="test.first", details={"n": 1})
    second = append_audit(db_session, action="test.second", entity_type="user", entity_id=5, details={"n": 2})
    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.row_hash
    assert second.entity_id == "5"
    result = verify_chain(db_session)
    assert result.ok and result.rows_checked == 2


def test_audit_details_never_store_secrets(db_session: Session) -> None:
    row = append_audit(
        db_session, action="test.secret",
        details={"username": "alice", "password": "hunter2", "nested": {"api_key": "k", "Authorization": "Bearer x"}},
    )
    assert row.details == {"username": "alice", "password": "***", "nested": {"api_key": "***", "Authorization": "***"}}


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_logs SET action = 'tampered'", "DELETE FROM audit_logs", "TRUNCATE audit_logs"],
)
def test_audit_log_refuses_changes(db_session: Session, statement: str) -> None:
    append_audit(db_session, action="test.guard")
    with pytest.raises(DBAPIError, match="append-only"), db_session.begin_nested():
        db_session.execute(text(statement))


def test_audit_delete_allowed_only_for_retention(db_session: Session) -> None:
    append_audit(db_session, action="test.retention")
    with db_session.begin_nested():
        db_session.execute(text("SET LOCAL tacd.audit_retention = 'on'"))
        db_session.execute(text("DELETE FROM audit_logs"))
    assert db_session.scalar(select(func.count()).select_from(AuditLog)) == 0


def test_tampering_is_detected(db_engine: Engine, db_session: Session) -> None:
    rows = [append_audit(db_session, action=f"test.tamper.{i}", details={"i": i}) for i in range(3)]
    assert verify_chain(db_session).ok
    # Simulate a privileged attacker who disables the trigger to edit history.
    db_session.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_no_update_delete"))
    db_session.execute(text("UPDATE audit_logs SET details = '{\"i\": 99}' WHERE id = :id"), {"id": rows[1].id})
    db_session.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_no_update_delete"))
    db_session.expire_all()
    result = verify_chain(db_session)
    assert not result.ok
    assert result.first_broken_id == rows[1].id
    assert result.reason == "row content does not match its hash"


def test_deleting_oldest_rows_without_checkpoint_is_detected(db_session: Session) -> None:
    """Removing the start of the chain without archiving it (no checkpoint) must not verify."""
    old = datetime.now(timezone.utc) - timedelta(days=400)
    for i in range(3):
        append_audit(db_session, action=f"test.old.{i}", now=old)
    append_audit(db_session, action="test.recent")
    db_session.execute(text("SET LOCAL tacd.audit_retention = 'on'"))
    db_session.execute(text("DELETE FROM audit_logs WHERE timestamp < now() - interval '365 days'"))
    db_session.expire_all()
    result = verify_chain(db_session)
    assert not result.ok
    assert result.reason == "oldest row does not link to the newest checkpoint"


def test_usernames_and_emails_are_unique_ignoring_case(db_session: Session) -> None:
    db_session.add(_user("Alice"))
    db_session.flush()
    for clash in (User(username="ALICE", email="other@example.test", password_hash="x", role=UserRole.VIEWER),
                  User(username="alice2", email="Alice@Example.test", password_hash="x", role=UserRole.VIEWER)):
        with pytest.raises(IntegrityError), db_session.begin_nested():
            db_session.add(clash)
            db_session.flush()


@pytest.mark.parametrize("table", ["audit_checkpoints", "retention_runs"])
def test_checkpoints_and_run_history_are_append_only(db_session: Session, table: str) -> None:
    if table == "audit_checkpoints":
        db_session.add(AuditCheckpoint(archive_file="a.jsonl", archive_sha256="0" * 64, first_archived_id=1,
                                       last_archived_id=1, row_count=1, first_prev_hash=GENESIS_HASH,
                                       last_row_hash="1" * 64))
    else:
        now = datetime.now(timezone.utc)
        db_session.add(RetentionRun(started_at=now, finished_at=now, dry_run=True,
                                    status=RetentionRunStatus.SUCCEEDED, triggered_by="test"))
    db_session.flush()
    for statement in (f"UPDATE {table} SET id = id", f"DELETE FROM {table}", f"TRUNCATE {table}"):
        with pytest.raises(DBAPIError, match="append-only"), db_session.begin_nested():
            db_session.execute(text(statement))
    # Even the audit retention switch does not unlock these tables.
    with pytest.raises(DBAPIError, match="append-only"), db_session.begin_nested():
        db_session.execute(text("SET LOCAL tacd.audit_retention = 'on'"))
        db_session.execute(text(f"DELETE FROM {table}"))


def test_password_with_reserved_characters_connects(db_settings: Settings, db_admin: Engine) -> None:
    """A real login with a password full of URL-reserved characters."""
    role, password = "tacd_reserved_chars_test", "p@ss:w/rd?#%&=+ ;'\"\\[]{}é"
    with db_admin.connect() as conn:
        raw = conn.connection.driver_connection  # psycopg connection: composes DDL with safe quoting
        raw.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
        try:
            raw.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(password)))
        except psycopg.errors.InsufficientPrivilege:
            pytest.skip("the database user lacks CREATEROLE; run as the docker compose superuser")
    engine = build_engine(db_settings.model_copy(update={
        "postgres_user": role, "postgres_password": SecretStr(password)}))
    try:
        with engine.connect() as conn:
            assert conn.execute(text("SELECT current_user")).scalar() == role
    finally:
        engine.dispose()
        with db_admin.connect() as conn:
            conn.connection.driver_connection.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
