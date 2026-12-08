"""Shared test fixtures.

Two kinds of tests:
- Unit tests build Settings from explicit test values and ignore any .env file.
- Database tests use the real .env connection details but run in a separate
  database named <POSTGRES_DB>_test, created fresh and migrated for each test
  session. Each test runs inside a transaction that is rolled back afterwards.
  If .env is missing or PostgreSQL is unreachable, database tests are skipped
  with the reason shown in the pytest summary.
"""

from __future__ import annotations

import time

import os
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.orm import Session

from app.api.system import get_health_checks
from app.config import ConfigurationError, Settings, load_settings
from app.database import build_engine
from app.main import create_app
from app.services.health import CheckFn

BACKEND_DIR = Path(__file__).resolve().parents[1]

# Test-only values; never real secrets.
TEST_SETTINGS: dict[str, object] = {
    "app_env": "test",
    "jwt_secret": "test-jwt-secret-value-that-is-long-enough-123",
    "postgres_user": "tacd_test",
    "postgres_password": "test-postgres-password",
    "postgres_db": "tacd_test",
    "neo4j_password": "test-neo4j-password",
    "health_check_timeout_seconds": 2,
}


@pytest.fixture
def make_settings(tmp_path: Path) -> Callable[..., Settings]:
    """Settings from explicit test values (ignores .env), with per-test overrides."""

    def _make(**overrides: object) -> Settings:
        values = {**TEST_SETTINGS, "upload_dir": tmp_path / "uploads", "log_dir": tmp_path / "logs", **overrides}
        values = {key: value for key, value in values.items() if value is not None}
        return load_settings(_env_file=None, **values)

    return _make


@pytest.fixture
def client_with_checks(make_settings: Callable[..., Settings]) -> Iterator[Callable[..., TestClient]]:
    """A test client whose health checks are replaced by the given functions."""
    clients: list[TestClient] = []

    def _make(checks: Mapping[str, CheckFn], **setting_overrides: object) -> TestClient:
        app = create_app(make_settings(**setting_overrides))
        app.dependency_overrides[get_health_checks] = lambda: checks
        client = TestClient(app)
        client.__enter__()  # runs the lifespan (creates folders and the engine)
        clients.append(client)
        return client

    yield _make
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def integration_enabled() -> Iterator[None]:
    if os.environ.get("TACD_INTEGRATION") != "1":
        pytest.skip("set TACD_INTEGRATION=1 with running databases to run integration tests")
    yield


# --- Database fixtures -------------------------------------------------------


def alembic_config(connection: object) -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    config.attributes["connection"] = connection
    config.attributes["configure_logger"] = False
    return config


def admin_engine(settings: Settings) -> Engine:
    """Autocommit engine on the configured database, used to create and drop test databases."""
    return create_engine(settings.database_url, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 3})


def recreate_database(admin: Engine, name: str) -> None:
    drop_database(admin, name)
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {conn.dialect.identifier_preparer.quote(name)}"))


def drop_database(admin: Engine, name: str, attempts: int = 20) -> None:
    """DROP ... WITH (FORCE) fails if a process of another role is in the database at that moment. When the
    owner is not a superuser, a passing autovacuum worker is enough; it finishes quickly, so retry briefly."""
    for attempt in range(attempts):
        try:
            with admin.connect() as conn:
                conn.execute(text(f"DROP DATABASE IF EXISTS {conn.dialect.identifier_preparer.quote(name)} WITH (FORCE)"))
            return
        except ProgrammingError as error:
            if "permission denied to terminate" not in str(error) or attempt == attempts - 1:
                raise
            time.sleep(0.5)


@pytest.fixture(scope="session")
def db_settings(tmp_path_factory: pytest.TempPathFactory) -> Settings:
    """The .env database settings, with every other external service made hermetic, so the suite gives the
    same result whatever the developer's .env can reach: Neo4j on a closed port (degraded mode), ChromaDB
    embedded in a temporary folder with offline embeddings, and no intel API keys. Tests that need a service
    override these explicitly; the live checks in test_health.py use the real .env instead."""
    try:
        settings = load_settings()
    except ConfigurationError as error:
        pytest.skip(f"database tests need a valid .env file: {error}")
    knowledge = tmp_path_factory.mktemp("knowledge")
    return settings.model_copy(update={
        "neo4j_uri": "bolt://127.0.0.1:9", "chroma_mode": "embedded", "chroma_path": knowledge / "chroma",
        "kb_dir": knowledge / "kb", "embedding_model": "hashing",
        "virustotal_api_key": None, "otx_api_key": None, "nvd_api_key": None})


@pytest.fixture(scope="session")
def db_admin(db_settings: Settings) -> Iterator[Engine]:
    admin = admin_engine(db_settings)
    try:
        with admin.connect():
            pass
    except OperationalError as error:
        admin.dispose()
        pytest.skip(f"PostgreSQL not reachable for database tests ({type(error).__name__}); is docker compose up?")
    yield admin
    admin.dispose()


@pytest.fixture(scope="session")
def db_engine(db_settings: Settings, db_admin: Engine) -> Iterator[Engine]:
    test_db = f"{db_settings.postgres_db}_test"
    recreate_database(db_admin, test_db)
    engine = build_engine(db_settings, database=test_db)
    with engine.begin() as conn:
        command.upgrade(alembic_config(conn), "head")
    yield engine
    engine.dispose()
    drop_database(db_admin, test_db)


@pytest.fixture
def scratch_database(db_settings: Settings, db_admin: Engine) -> Iterator[Callable[[str], Engine]]:
    """Factory for throwaway databases (unmigrated) for tests that need real commits
    from several connections, or that move migrations up and down."""
    created: list[tuple[str, Engine]] = []

    def _make(revision: str | None = "head") -> Engine:
        name = f"{db_settings.postgres_db}_scratch_{len(created)}"
        recreate_database(db_admin, name)
        engine = build_engine(db_settings, database=name)
        if revision:
            with engine.begin() as conn:
                command.upgrade(alembic_config(conn), revision)
        created.append((name, engine))
        return engine

    yield _make
    for name, engine in created:
        engine.dispose()
        drop_database(db_admin, name)


@pytest.fixture
def db_session(db_engine: Engine) -> Iterator[Session]:
    """A session whose work is rolled back after the test, even if the test commits."""
    connection = db_engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint", expire_on_commit=False)
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()
