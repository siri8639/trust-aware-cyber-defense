"""Authentication and role checks through the HTTP API, against a real database."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.core.errors import AppError
from app.core.security import create_access_token, hash_password
from app.database import get_db
from app.main import create_app
from app.models import AuditLog, User
from app.models.enums import UserRole
from app.services.audit import append_audit
from app.services.retention import run_retention
from app.services.users import create_user

PASSWORD = "Tidal-Granite-Lantern-42"
API = "/api/v1"


@pytest.fixture
def client(make_settings: Callable[..., Settings], db_session: Session) -> Iterator[TestClient]:
    app = create_app(make_settings(login_max_failures=3))

    def _db() -> Iterator[Session]:
        yield db_session

    app.dependency_overrides[get_db] = _db
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def add_user(db: Session, username: str, role: UserRole, *, active: bool = True) -> User:
    user = User(username=username, email=f"{username}@example.test", password_hash=hash_password(PASSWORD),
                role=role, is_active=active)
    db.add(user)
    db.flush()
    return user


def login(client: TestClient, username: str, password: str = PASSWORD) -> str:
    response = client.post(f"{API}/auth/login", data={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def audit_actions(db: Session) -> list[str]:
    return list(db.scalars(select(AuditLog.action).order_by(AuditLog.id)))


def test_register_creates_viewer_and_audits(client: TestClient, db_session: Session) -> None:
    response = client.post(f"{API}/auth/register",
                           json={"username": "newbie", "email": "New@Example.test", "password": PASSWORD})
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["role"] == "viewer" and body["email"] == "new@example.test"
    assert "password" not in response.text and "password_hash" not in body
    assert "auth.register" in audit_actions(db_session)


def test_register_rejects_duplicates_and_weak_passwords(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "taken", UserRole.VIEWER)
    duplicate = client.post(f"{API}/auth/register",
                            json={"username": "TAKEN", "email": "x@example.test", "password": PASSWORD})
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "already_registered"

    weak = client.post(f"{API}/auth/register",
                       json={"username": "weakling", "email": "w@example.test", "password": "password1234"})
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "weak_password"
    assert "password1234" not in weak.text


def test_login_me_logout_cycle(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "analyst1", UserRole.ANALYST)
    token = login(client, "analyst1")
    me = client.get(f"{API}/auth/me", headers=auth(token))
    assert me.status_code == 200 and me.json()["role"] == "analyst"

    assert client.post(f"{API}/auth/logout", headers=auth(token)).status_code == 204
    after = client.get(f"{API}/auth/me", headers=auth(token))
    assert after.status_code == 401
    assert after.headers["WWW-Authenticate"] == "Bearer"
    assert audit_actions(db_session)[-2:] == ["auth.login", "auth.logout"]


def test_failed_logins_look_identical_and_are_audited(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "realuser", UserRole.VIEWER)
    wrong_password = client.post(f"{API}/auth/login", data={"username": "realuser", "password": "Wrong-Password-99"})
    unknown_user = client.post(f"{API}/auth/login", data={"username": "ghost", "password": "Wrong-Password-99"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json()["error"]["message"] == unknown_user.json()["error"]["message"]
    assert audit_actions(db_session).count("auth.login_failed") == 2
    failed = db_session.scalars(select(AuditLog).where(AuditLog.action == "auth.login_failed")).first()
    assert failed is not None and "Wrong-Password" not in str(failed.details)


def test_inactive_user_cannot_log_in(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "sleeper", UserRole.ANALYST, active=False)
    response = client.post(f"{API}/auth/login", data={"username": "sleeper", "password": PASSWORD})
    assert response.status_code == 401


def test_repeated_failures_are_rate_limited(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "target", UserRole.VIEWER)
    for _ in range(3):
        assert client.post(f"{API}/auth/login", data={"username": "target", "password": "Bad-Guess-0001x"}).status_code == 401
    blocked = client.post(f"{API}/auth/login", data={"username": "target", "password": PASSWORD})
    assert blocked.status_code == 429  # even the right password is refused while blocked
    assert "Retry-After" in blocked.headers
    assert "auth.login_blocked" in audit_actions(db_session)


def test_missing_and_bad_tokens_are_rejected(client: TestClient) -> None:
    assert client.get(f"{API}/auth/me").status_code == 401
    assert client.get(f"{API}/auth/me", headers=auth("not.a.token")).status_code == 401


def test_role_checks(client: TestClient, db_session: Session) -> None:
    viewer = add_user(db_session, "viewer1", UserRole.VIEWER)
    add_user(db_session, "analyst2", UserRole.ANALYST)
    admin = add_user(db_session, "admin1", UserRole.ADMIN)

    for name in ("viewer1", "analyst2"):
        token = login(client, name)
        assert client.get(f"{API}/auth/users", headers=auth(token)).status_code == 403
        assert client.patch(f"{API}/auth/users/{viewer.id}/role", json={"role": "admin"},
                            headers=auth(token)).status_code == 403

    admin_token = login(client, "admin1")
    listing = client.get(f"{API}/auth/users?limit=2", headers=auth(admin_token))
    assert listing.status_code == 200
    assert listing.json()["total"] == 3 and len(listing.json()["items"]) == 2

    promoted = client.patch(f"{API}/auth/users/{viewer.id}/role", json={"role": "analyst"}, headers=auth(admin_token))
    assert promoted.status_code == 200 and promoted.json()["role"] == "analyst"
    own = client.patch(f"{API}/auth/users/{admin.id}/role", json={"role": "viewer"}, headers=auth(admin_token))
    assert own.status_code == 409
    role_change = db_session.scalars(select(AuditLog).where(AuditLog.action == "auth.role_changed")).one()
    assert role_change.details == {"from": "viewer", "to": "analyst"}


def test_role_change_applies_to_existing_token(client: TestClient, db_session: Session) -> None:
    user = add_user(db_session, "demoted", UserRole.ADMIN)
    token = login(client, "demoted")
    assert client.get(f"{API}/auth/users", headers=auth(token)).status_code == 200
    user.role = UserRole.VIEWER
    db_session.flush()
    assert client.get(f"{API}/auth/users", headers=auth(token)).status_code == 403


def test_registration_can_be_disabled(make_settings: Callable[..., Settings], db_session: Session) -> None:
    app = create_app(make_settings(allow_self_registration=False))
    app.dependency_overrides[get_db] = lambda: (yield db_session)
    with TestClient(app) as test_client:
        response = test_client.post(f"{API}/auth/register",
                                    json={"username": "late", "email": "l@example.test", "password": PASSWORD})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "registration_disabled"


def test_admin_can_verify_audit_chain(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "auditor", UserRole.ADMIN)
    token = login(client, "auditor")
    response = client.get(f"{API}/audit/verify", headers=auth(token))
    assert response.status_code == 200
    assert response.json()["ok"] is True


# --- Review additions: deactivation, tokens, concurrency, audit API -----------


def test_deactivation_blocks_existing_token_and_login(client: TestClient, db_session: Session) -> None:
    admin = add_user(db_session, "boss", UserRole.ADMIN)
    worker = add_user(db_session, "worker", UserRole.ANALYST)
    worker_token, admin_token = login(client, "worker"), login(client, "boss")
    assert client.get(f"{API}/auth/me", headers=auth(worker_token)).status_code == 200

    response = client.post(f"{API}/auth/users/{worker.id}/deactivate", headers=auth(admin_token))
    assert response.status_code == 200 and response.json()["is_active"] is False
    assert client.get(f"{API}/auth/me", headers=auth(worker_token)).status_code == 401
    assert client.post(f"{API}/auth/login", data={"username": "worker", "password": PASSWORD}).status_code == 401
    inactive = client.get(f"{API}/auth/users?active=false", headers=auth(admin_token)).json()
    assert [u["username"] for u in inactive["items"]] == ["worker"]

    assert client.post(f"{API}/auth/users/{worker.id}/reactivate", headers=auth(admin_token)).status_code == 200
    assert login(client, "worker")
    actions = audit_actions(db_session)
    assert "auth.user_deactivated" in actions and "auth.user_reactivated" in actions
    assert client.post(f"{API}/auth/users/{admin.id}/deactivate", headers=auth(admin_token)).status_code == 409
    assert client.post(f"{API}/auth/users/99999/deactivate", headers=auth(admin_token)).status_code == 404


def test_only_admins_can_deactivate(client: TestClient, db_session: Session) -> None:
    target = add_user(db_session, "target2", UserRole.VIEWER)
    add_user(db_session, "analyst3", UserRole.ANALYST)
    token = login(client, "analyst3")
    assert client.post(f"{API}/auth/users/{target.id}/deactivate", headers=auth(token)).status_code == 403


def test_revoked_token_is_rejected_everywhere(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "admin9", UserRole.ADMIN)
    token = login(client, "admin9")
    assert client.post(f"{API}/auth/logout", headers=auth(token)).status_code == 204
    for method, path in (("get", "/auth/me"), ("get", "/auth/users"), ("get", "/audit/logs"),
                         ("post", "/auth/logout")):
        assert getattr(client, method)(f"{API}{path}", headers=auth(token)).status_code == 401
    assert login(client, "admin9")  # a fresh login still works


def test_expired_token_is_rejected_by_the_api(
    client: TestClient, db_session: Session, make_settings: Callable[..., Settings]
) -> None:
    user = add_user(db_session, "late2", UserRole.ADMIN)
    settings = client.app.state.settings
    expired, _ = create_access_token(user.id, user.role, settings,
                                     now=datetime.now(timezone.utc) - timedelta(minutes=settings.access_token_minutes + 1))
    response = client.get(f"{API}/auth/me", headers=auth(expired))
    assert response.status_code == 401 and response.headers["WWW-Authenticate"] == "Bearer"


def test_promotion_grants_access_on_next_request(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "chief", UserRole.ADMIN)
    rookie = add_user(db_session, "rookie", UserRole.VIEWER)
    rookie_token, chief_token = login(client, "rookie"), login(client, "chief")
    assert client.get(f"{API}/audit/logs", headers=auth(rookie_token)).status_code == 403
    client.patch(f"{API}/auth/users/{rookie.id}/role", json={"role": "admin"}, headers=auth(chief_token))
    assert client.get(f"{API}/audit/logs", headers=auth(rookie_token)).status_code == 200


def test_concurrent_duplicate_registration(scratch_database: Callable[..., Engine]) -> None:
    """Two transactions register the same name at once; the database index decides, the loser gets 409."""
    factory = sessionmaker(bind=scratch_database(), expire_on_commit=False)
    first, second = factory(), factory()
    outcome: dict[str, object] = {}
    try:
        create_user(first, username="racer", email="racer@example.test", password=PASSWORD,
                    role=UserRole.VIEWER, audit_action="auth.register")  # inserted, not yet committed

        def register_same_name_differently_cased() -> None:
            try:
                create_user(second, username="RACER", email="other@example.test", password=PASSWORD,
                            role=UserRole.VIEWER, audit_action="auth.register")
                outcome["result"] = "created"
            except AppError as error:
                outcome["result"] = (error.status_code, error.code)

        thread = threading.Thread(target=register_same_name_differently_cased)
        thread.start()
        time.sleep(0.5)  # the second insert is now waiting on the first transaction's index entry
        first.commit()
        thread.join(timeout=10)
        assert outcome["result"] == (409, "already_registered")
    finally:
        second.rollback()
        first.close()
        second.close()


def test_many_parallel_registrations_create_exactly_one_user(scratch_database: Callable[..., Engine]) -> None:
    factory = sessionmaker(bind=scratch_database(), expire_on_commit=False)

    def attempt(i: int) -> object:
        with factory() as session:
            try:
                create_user(session, username="crowd" if i % 2 else "CROWD", email=f"crowd{i}@example.test",
                            password=PASSWORD, role=UserRole.VIEWER, audit_action="auth.register")
                session.commit()
                return "created"
            except AppError as error:
                session.rollback()
                return error.status_code
            except Exception as error:  # noqa: BLE001 - any other error is a test failure
                return type(error).__name__

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count("created") == 1
    assert results.count(409) == 7
    with factory() as session:
        assert session.scalar(select(func.count()).select_from(User)) == 1


def test_audit_log_filters_and_pagination(client: TestClient, db_session: Session) -> None:
    admin = add_user(db_session, "auditor2", UserRole.ADMIN)
    add_user(db_session, "someone", UserRole.VIEWER)
    token = login(client, "auditor2")
    client.post(f"{API}/auth/login", data={"username": "someone", "password": "Wrong-Guess-9999"})
    append_audit(db_session, action="incident.updated", user_id=admin.id, entity_type="incident", entity_id=7,
                 now=datetime(2026, 1, 1, tzinfo=timezone.utc))

    def get(query: str) -> dict:
        response = client.get(f"{API}/audit/logs?{query}", headers=auth(token))
        assert response.status_code == 200, response.text
        return response.json()

    assert [r["action"] for r in get("action=auth.login_failed")["items"]] == ["auth.login_failed"]
    assert {r["action"] for r in get("action_prefix=auth.")["items"]} >= {"auth.login", "auth.login_failed"}
    assert get("action_prefix=auth%25")["total"] == 0  # % is matched literally, not as a wildcard
    assert get("entity_type=incident&entity_id=7")["total"] == 1
    assert get(f"user_id={admin.id}&until=2026-06-01T00:00:00Z")["total"] == 1
    assert get("since=2026-06-01T00:00:00Z&action=incident.updated")["total"] == 0
    page1, page2 = get("limit=2&offset=0"), get("limit=2&offset=2")
    assert page1["total"] == page2["total"] == 3  # login, failed login, incident.updated
    assert (len(page1["items"]), len(page2["items"])) == (2, 1)
    assert page1["items"][0]["id"] > page1["items"][1]["id"] > page2["items"][0]["id"]  # newest first
    bad = client.get(f"{API}/audit/logs?since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z", headers=auth(token))
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "invalid_range"
    assert client.get(f"{API}/audit/logs?limit=500", headers=auth(token)).status_code == 422


def test_audit_endpoints_are_admin_only(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "analyst5", UserRole.ANALYST)
    token = login(client, "analyst5")
    for path in ("/audit/logs", "/audit/verify", "/audit/retention-runs"):
        assert client.get(f"{API}{path}", headers=auth(token)).status_code == 403


def test_retention_history_and_full_verification_via_api(client: TestClient, db_session: Session) -> None:
    add_user(db_session, "ops", UserRole.ADMIN)
    token = login(client, "ops")
    run_retention(db_session, client.app.state.settings, triggered_by="api-test", dry_run=True)
    runs = client.get(f"{API}/audit/retention-runs", headers=auth(token)).json()
    assert runs["total"] == 1 and runs["items"][0]["triggered_by"] == "api-test" and runs["items"][0]["dry_run"]
    verified = client.get(f"{API}/audit/verify?include_archives=true", headers=auth(token)).json()
    assert verified["ok"] is True and verified["archives"]["checkpoints_checked"] == 0
