"""Migration and rollback verification, each test on its own throwaway database."""

from __future__ import annotations

import inspect as inspect_module
from collections.abc import Callable

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, inspect, text

from tests.conftest import alembic_config

ScratchFactory = Callable[..., Engine]
NEW_IN_0002 = {"audit_checkpoints", "retention_runs", "pending_file_deletions"}


def _tables(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names()) - {"alembic_version"}


def _revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar()


def _migrate(engine: Engine, direction: str, target: str) -> None:
    with engine.begin() as conn:
        getattr(command, direction)(alembic_config(conn), target)


def test_history_is_linear_and_every_revision_can_downgrade() -> None:
    script = ScriptDirectory.from_config(alembic_config(None))
    assert len(script.get_heads()) == 1, "migration history must not branch"
    revisions = list(script.walk_revisions())
    assert [r.revision for r in reversed(revisions)] == ["0001", "0002", "0003"]
    for revision in revisions:
        downgrade_source = inspect_module.getsource(revision.module.downgrade)
        assert "op." in downgrade_source, f"revision {revision.revision} has an empty downgrade"


def test_full_cycle_base_to_head_and_back(scratch_database: ScratchFactory) -> None:
    engine = scratch_database(revision=None)
    _migrate(engine, "upgrade", "head")
    assert len(_tables(engine)) == 22 and _revision(engine) == "0003"
    _migrate(engine, "downgrade", "base")
    assert _tables(engine) == set()
    _migrate(engine, "upgrade", "head")
    assert len(_tables(engine)) == 22
    with engine.connect() as conn:
        command.check(alembic_config(conn))  # models and schema match after the cycle


def test_step_up_and_down_preserves_existing_data(scratch_database: ScratchFactory) -> None:
    engine = scratch_database(revision="0001")
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO users (username, email, password_hash, role) "
                          "VALUES ('keeper', 'keeper@example.test', 'x', 'admin')"))
        conn.execute(text("INSERT INTO ingestion_jobs (source_type, size_bytes, status, accepted_count, "
                          "rejected_count, data_mode) VALUES ('pcap', 10, 'completed', 1, 0, 'uploaded')"))

    _migrate(engine, "upgrade", "0002")
    assert NEW_IN_0002 <= _tables(engine)
    columns = {c["name"] for c in inspect(engine).get_columns("ingestion_jobs")}
    assert "raw_deletion_requested_at" in columns

    _migrate(engine, "downgrade", "0001")
    assert _revision(engine) == "0001"
    assert not (NEW_IN_0002 & _tables(engine))
    assert "raw_deletion_requested_at" not in {c["name"] for c in inspect(engine).get_columns("ingestion_jobs")}
    with engine.connect() as conn:
        assert conn.execute(text("SELECT username FROM users")).scalar() == "keeper"
        assert conn.execute(text("SELECT count(*) FROM ingestion_jobs")).scalar() == 1

    _migrate(engine, "upgrade", "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM users")).scalar() == 1


def test_0002_refuses_case_insensitive_duplicates_and_rolls_back(scratch_database: ScratchFactory) -> None:
    engine = scratch_database(revision="0001")
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO users (username, email, password_hash, role) VALUES "
                          "('Bob', 'bob1@example.test', 'x', 'viewer'), ('bob', 'bob2@example.test', 'x', 'viewer')"))
    with pytest.raises(RuntimeError, match="differs only by case"):
        _migrate(engine, "upgrade", "0002")
    # Transactional DDL: nothing from 0002 was left behind.
    assert _revision(engine) == "0001"
    assert not (NEW_IN_0002 & _tables(engine))


def test_downgrade_removes_append_only_triggers(scratch_database: ScratchFactory) -> None:
    engine = scratch_database(revision="head")
    _migrate(engine, "downgrade", "0001")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM pg_proc WHERE proname = 'append_only_guard'")).scalar() == 0
        # The 0001 audit-log guard is still in place.
        assert conn.execute(text("SELECT count(*) FROM pg_proc WHERE proname = 'audit_logs_guard'")).scalar() == 1
