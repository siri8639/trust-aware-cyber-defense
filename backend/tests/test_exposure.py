"""Secret-exposure scan (review item 12).

Drives every current endpoint, including failure paths, with recognisable
secret values, then searches all response bodies and headers, the log file,
captured log records and the audit table for those values.

Scope: the endpoints that exist in Phase 3.1. Evidence payloads are not served
by any endpoint yet; the test still plants a marked payload in the database so
that endpoints added in later phases are caught if they are added to this scan.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.system import get_health_checks
from app.config import Settings
from app.database import get_db
from app.main import create_app
from app.models import AuditLog, NetworkEvent
from app.models.enums import DataMode

API = "/api/v1"
USER_PASSWORD = "Cobalt-Meridian-Falcon-8841"
ADMIN_PASSWORD = "Saffron-Glacier-Orbit-5502"
PAYLOAD_MARKER = "EVIDENCE-PAYLOAD-MARKER-7f3a"
SECRETS = {
    "jwt_secret": "exposure-test-jwt-secret-0123456789abcdef",
    "postgres_password": "pg-exposure-secret-p@ss/word",
    "neo4j_password": "neo4j-exposure-secret-9876",
    "virustotal_api_key": "vt-exposure-key-abcdef123456",
    "otx_api_key": "otx-exposure-key-654321fedcba",
}


@pytest.fixture
def scan(make_settings: Callable[..., Settings], db_session: Session,
         caplog: pytest.LogCaptureFixture) -> Iterator[dict[str, object]]:
    settings = make_settings(**SECRETS)
    app = create_app(settings)
    app.dependency_overrides[get_db] = lambda: (yield db_session)

    def failing_postgres() -> None:
        raise ConnectionError(f"could not connect: password={SECRETS['postgres_password']} rejected")

    app.dependency_overrides[get_health_checks] = lambda: {"postgres": failing_postgres}

    @app.get("/explode")
    def explode() -> None:
        raise RuntimeError(f"crash while using key {SECRETS['virustotal_api_key']}")

    responses: list[Response] = []
    with caplog.at_level(logging.DEBUG), TestClient(app, raise_server_exceptions=False) as client:
        yield {"client": client, "responses": responses, "settings": settings, "db": db_session, "caplog": caplog}


def _call(state: dict[str, object], method: str, path: str, **kwargs: object) -> Response:
    client: TestClient = state["client"]  # type: ignore[assignment]
    response = getattr(client, method)(path, **kwargs)
    state["responses"].append(response)  # type: ignore[union-attr]
    return response


def test_no_secrets_in_responses_logs_or_audit(scan: dict[str, object]) -> None:
    db: Session = scan["db"]  # type: ignore[assignment]
    settings: Settings = scan["settings"]  # type: ignore[assignment]
    db.add(NetworkEvent(event_hash="f" * 64, original_time_present=False, collected_at=datetime.now(timezone.utc),
                        event_type="http", source_name="test", data_mode=DataMode.DEMO,
                        raw_data={"body": PAYLOAD_MARKER}))
    db.flush()

    # Accounts: an admin via the API path a CLI would use, and a self-registered user.
    _call(scan, "post", f"{API}/auth/register",
          json={"username": "exposer", "email": "e@example.test", "password": USER_PASSWORD})
    _call(scan, "post", f"{API}/auth/register",
          json={"username": "x", "email": "bad", "password": USER_PASSWORD})          # validation error
    _call(scan, "post", f"{API}/auth/register",
          json={"username": "weak1", "email": "w@example.test", "password": "password1234"})  # policy error
    from app.core.security import hash_password
    from app.models import User
    from app.models.enums import UserRole
    db.add(User(username="root1", email="r@example.test", password_hash=hash_password(ADMIN_PASSWORD),
                role=UserRole.ADMIN))
    db.flush()

    _call(scan, "post", f"{API}/auth/login", data={"username": "exposer", "password": "Wrong-" + USER_PASSWORD})
    user_login = _call(scan, "post", f"{API}/auth/login", data={"username": "exposer", "password": USER_PASSWORD})
    admin_login = _call(scan, "post", f"{API}/auth/login", data={"username": "root1", "password": ADMIN_PASSWORD})
    user_token, admin_token = user_login.json()["access_token"], admin_login.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    for path in ("/auth/me", "/auth/users", "/audit/logs?limit=200", "/audit/verify?include_archives=true",
                 "/audit/retention-runs", "/system/health", "/system/live", "/openapi.json"):
        _call(scan, "get", f"{API}{path}", headers=admin_headers)
    _call(scan, "get", f"{API}/auth/me", headers={"Authorization": f"Bearer {user_token}x"})  # bad token
    _call(scan, "get", "/explode")
    _call(scan, "post", f"{API}/auth/logout", headers={"Authorization": f"Bearer {user_token}"})

    forbidden = [*SECRETS.values(), USER_PASSWORD, ADMIN_PASSWORD, "Wrong-" + USER_PASSWORD, "password1234",
                 PAYLOAD_MARKER, "$argon2"]
    responses: list[Response] = scan["responses"]  # type: ignore[assignment]
    for response in responses:
        text = response.text + " " + " ".join(f"{k}: {v}" for k, v in response.headers.items())
        is_login = response in (user_login, admin_login)
        for value in forbidden:
            assert value not in text, f"{value!r} exposed by {response.request.method} {response.request.url.path}"
        for token in (user_token, admin_token):
            # A token may appear only in the login response that issued it.
            if not (is_login and token in response.json().get("access_token", "")):
                assert token not in text, f"token exposed by {response.request.method} {response.request.url.path}"

    assert any(r.status_code == 500 for r in responses) and any(r.status_code == 422 for r in responses)

    for handler in logging.getLogger().handlers:
        handler.flush()
    log_file = (settings.log_dir / "app.log").read_text(encoding="utf-8")
    caplog: pytest.LogCaptureFixture = scan["caplog"]  # type: ignore[assignment]
    # Format every captured record with the application's own (scrubbing) console handler.
    app_handler = next(h for h in logging.getLogger().handlers if getattr(h, "_tacd_handler", False))
    formatted = "\n".join(app_handler.format(record) for record in caplog.records)
    assert len(caplog.records) > 10  # the scan really saw log output
    audit_text = " ".join(str(row.details) for row in db.scalars(select(AuditLog)))
    for source_name, text in (("log file", log_file), ("formatted log records", formatted), ("audit log", audit_text)):
        for value in [*forbidden, user_token, admin_token]:
            assert value not in text, f"{value!r} found in {source_name}"
    assert "crash while using key ***" in log_file  # the error was logged, with the key scrubbed


def test_response_schemas_never_include_password_fields(make_settings: Callable[..., Settings]) -> None:
    schema = create_app(make_settings()).openapi()
    for name, component in schema["components"]["schemas"].items():
        if name.endswith(("Out", "Page", "Response", "Report")):
            fields = set(component.get("properties", {}))
            assert not {f for f in fields if "password" in f or f == "jwt_secret"}, name
