"""Least-privilege API database role (review gap G1) and the UTC/updated_at fixes (G2, G3)."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.database import build_engine
from app.main import create_app
from app.models import Alert, Incident
from app.models.enums import AttackCategory, DetectionMethod, IncidentStatus, Severity
from app.services.db_roles import check_app_role_privileges, drop_role, provision_app_role, revoke_app_role

APP_PASSWORD = "app-role-p@ss:word/42"  # reserved URL characters on purpose


@pytest.fixture
def owner_engine(scratch_database: Callable[..., Engine]) -> Engine:
    """A migrated throwaway database per test: these tests commit, so they must not share the test database."""
    return scratch_database()


@pytest.fixture
def app_role(db_settings: Settings, db_admin: Engine, owner_engine: Engine) -> Iterator[tuple[Settings, Engine]]:
    """A freshly provisioned app role on a throwaway database; dropped afterwards."""
    db_engine = owner_engine
    role = f"tacd_app_test_{uuid.uuid4().hex[:8]}"
    test_db = db_engine.url.database
    with db_engine.begin() as conn:
        try:
            provision_app_role(conn, role=role, password=APP_PASSWORD, database=test_db)
        except (DBAPIError, psycopg.errors.InsufficientPrivilege) as error:
            pytest.skip(f"the database user cannot create roles ({type(error).__name__})")
    settings = db_settings.model_copy(update={"postgres_db": test_db, "postgres_app_user": role,
                                              "postgres_app_password": __import__("pydantic").SecretStr(APP_PASSWORD)})
    engine = build_engine(settings, as_app_role=True)
    yield settings, engine
    engine.dispose()
    with db_engine.begin() as owner_conn:
        revoke_app_role(owner_conn, role=role, database=test_db)
    with db_admin.connect() as admin_conn:
        drop_role(admin_conn, role)


def _expect_denied(engine: Engine, statement: str) -> str:
    with engine.connect() as conn, pytest.raises((ProgrammingError, DBAPIError)) as caught:
        conn.execute(text(statement))
    return str(caught.value.orig)


def test_provisioned_role_matches_policy(app_role: tuple[Settings, Engine], owner_engine: Engine) -> None:
    settings, _ = app_role
    with owner_engine.connect() as conn:
        check = check_app_role_privileges(conn, settings.postgres_app_user)
    assert check.ok, check.problems


def test_app_role_cannot_change_or_unprotect_audit_tables(app_role: tuple[Settings, Engine]) -> None:
    _, engine = app_role
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO audit_logs (action, details, timestamp, prev_hash, row_hash) "
                          "VALUES ('role.test', '{}', now(), repeat('0', 64), md5(random()::text) || md5(random()::text))"))
    for table in ("audit_logs", "audit_checkpoints", "retention_runs"):
        for statement in (f"UPDATE {table} SET id = id", f"DELETE FROM {table}", f"TRUNCATE {table}"):
            assert "permission denied" in _expect_denied(engine, statement)
        # Unlike the owner, the app role cannot switch the guard triggers off.
        assert "must be owner" in _expect_denied(engine, f"ALTER TABLE {table} DISABLE TRIGGER ALL")
    assert "permission denied" in _expect_denied(
        engine, "BEGIN; SET LOCAL tacd.audit_retention = 'on'; DELETE FROM audit_logs; COMMIT;")


def test_app_role_cannot_change_schema_or_migration_state(app_role: tuple[Settings, Engine]) -> None:
    _, engine = app_role
    assert "permission denied" in _expect_denied(engine, "CREATE TABLE intruder (id int)")
    assert "permission denied" in _expect_denied(engine, "UPDATE alembic_version SET version_num = 'x'")
    assert "must be owner" in _expect_denied(engine, "DROP TABLE users")


def test_policy_check_detects_a_widened_grant(app_role: tuple[Settings, Engine], owner_engine: Engine) -> None:
    db_engine = owner_engine
    settings, _ = app_role
    role = settings.postgres_app_user
    with db_engine.begin() as conn:
        conn.connection.driver_connection.execute(
            sql.SQL("GRANT UPDATE ON audit_logs TO {}").format(sql.Identifier(role)))
        check = check_app_role_privileges(conn, role)
        assert not check.ok and "audit_logs: has UPDATE, which the policy forbids" in check.problems
        provision_app_role(conn, role=role, password=APP_PASSWORD, database=db_engine.url.database)  # idempotent repair
        assert check_app_role_privileges(conn, role).ok


def test_policy_check_reports_missing_role(db_engine: Engine) -> None:
    with db_engine.connect() as conn:
        check = check_app_role_privileges(conn, "tacd_no_such_role")
    assert not check.ok and "does not exist" in check.problems[0]


def test_full_auth_flow_works_as_app_role(app_role: tuple[Settings, Engine], tmp_path) -> None:  # noqa: ANN001
    settings, _ = app_role
    settings = settings.model_copy(update={"upload_dir": tmp_path / "u", "log_dir": tmp_path / "l"})
    app = create_app(settings)
    user = f"roleuser{uuid.uuid4().hex[:6]}"
    with TestClient(app) as client:
        assert client.app.state.engine.url.username == settings.postgres_app_user
        assert client.post("/api/v1/auth/register", json={"username": user, "email": f"{user}@example.test",
                                                          "password": "Cobalt-Meridian-Falcon-8841"}).status_code == 201
        login = client.post("/api/v1/auth/login", data={"username": user, "password": "Cobalt-Meridian-Falcon-8841"})
        assert login.status_code == 200
        token = login.json()["access_token"]
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        assert client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}).status_code == 204
        health = client.get("/api/v1/system/health").json()
        assert next(s for s in health["services"] if s["name"] == "postgres")["status"] == "ok"


# --- G3: sessions in UTC; G2: incidents.updated_at ---------------------------------


def test_sessions_use_utc_whatever_the_database_default(db_settings: Settings, scratch_database: Callable[..., Engine],
                                                       db_admin: Engine) -> None:
    engine = scratch_database(revision=None)
    name = engine.url.database
    with db_admin.connect() as conn:
        conn.execute(text(f'ALTER DATABASE "{name}" SET timezone = \'Asia/Kolkata\''))
    engine.dispose()
    with engine.connect() as conn:
        assert conn.execute(text("SHOW timezone")).scalar() == "UTC"
        assert conn.execute(text("SELECT to_char(now(), 'TZ')")).scalar() == "UTC"


def test_incident_updated_at_changes_on_update(scratch_database: Callable[..., Engine]) -> None:
    factory = sessionmaker(bind=scratch_database(), expire_on_commit=False)
    with factory() as db:
        alert = Alert(attack_type=AttackCategory.PORT_SCAN, severity=Severity.LOW, severity_basis={},
                      detection_confidence=0.5, confidence_basis={}, detection_source="t",
                      detection_method=DetectionMethod.RULE, detector_id="d", detector_version="1",
                      evidence={}, evidence_root_ids=[])
        db.add(alert)
        db.flush()
        incident = Incident(alert_id=alert.id, incident_name="t", attack_type=alert.attack_type,
                            severity=alert.severity)
        db.add(incident)
        db.commit()
        db.refresh(incident)
        created, first_update = incident.created_at, incident.updated_at
        time.sleep(0.05)
        incident.incident_status = IncidentStatus.INVESTIGATING
        db.commit()
        db.refresh(incident)
        assert incident.updated_at > first_update and incident.created_at == created
