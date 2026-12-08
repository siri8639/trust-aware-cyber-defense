"""Password hashing, password policy, tokens and the login limiter (no database needed)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.config import Settings
from app.core.rate_limit import FailureLimiter
from app.core.security import (
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    password_problems,
    verify_password,
)
from app.models.enums import UserRole

SettingsFactory = Callable[..., Settings]


def test_password_hash_round_trip() -> None:
    stored = hash_password("correct horse battery")
    assert stored.startswith("$argon2id$")
    assert verify_password(stored, "correct horse battery")
    assert not verify_password(stored, "wrong horse battery")


@pytest.mark.parametrize("stored", [None, "", "not-a-hash", "$argon2id$broken"])
def test_verify_never_raises_on_bad_hashes(stored: str | None) -> None:
    assert verify_password(stored, "anything at all") is False


@pytest.mark.parametrize(
    ("password", "username", "expected"),
    [
        ("short", "alice", "at least 12"),
        ("alice-is-great-2026", "alice", "username"),
        ("password1234", "bob", "easy to guess"),
        ("aaaaaaaaaaaaaaa", "bob", "easy to guess"),
        ("x" * 129, "bob", "at most 128"),
    ],
)
def test_password_policy(password: str, username: str, expected: str) -> None:
    assert any(expected in problem for problem in password_problems(password, username))


def test_good_password_passes_policy() -> None:
    assert password_problems("Tidal-Granite-Lantern-42", "alice") == []


def test_token_round_trip(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    token, claims = create_access_token(7, UserRole.ANALYST, settings)
    decoded = decode_access_token(token, settings)
    assert decoded == claims
    assert decoded.user_id == 7 and decoded.role is UserRole.ANALYST


def test_expired_token_rejected(make_settings: SettingsFactory) -> None:
    settings = make_settings(access_token_minutes=5)
    token, _ = create_access_token(1, UserRole.VIEWER, settings, now=datetime.now(timezone.utc) - timedelta(minutes=6))
    with pytest.raises(InvalidTokenError):
        decode_access_token(token, settings)


def test_token_signed_with_other_secret_rejected(make_settings: SettingsFactory) -> None:
    token, _ = create_access_token(1, UserRole.ADMIN, make_settings(jwt_secret="another-secret-that-is-long-enough-0001"))
    with pytest.raises(InvalidTokenError):
        decode_access_token(token, make_settings())


def test_unsigned_and_incomplete_tokens_rejected(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    now = datetime.now(timezone.utc)
    unsigned = jwt.encode({"sub": "1", "role": "admin", "jti": "x", "iat": now, "exp": now + timedelta(minutes=5)},
                          key=None, algorithm="none")
    missing_jti = jwt.encode({"sub": "1", "role": "admin", "iat": now, "exp": now + timedelta(minutes=5)},
                             settings.jwt_secret.get_secret_value(), algorithm="HS256")
    for token in (unsigned, missing_jti, "garbage"):
        with pytest.raises(InvalidTokenError):
            decode_access_token(token, settings)


def test_limiter_memory_is_bounded() -> None:
    limiter = FailureLimiter(max_failures=3, window_seconds=60, max_keys=100)
    for i in range(1000):
        limiter.record_failure(f"attacker|user{i}", now=1.0)
    assert len(limiter) <= 100
    # Each key stores at most max_failures timestamps, however many failures it sees.
    for _ in range(50):
        limiter.record_failure("hot", now=2.0)
    assert len(limiter._failures["hot"]) == 3


def test_limiter_evicts_least_recently_active_first() -> None:
    limiter = FailureLimiter(max_failures=3, window_seconds=600, max_keys=3)
    for key in ("a", "b", "c"):
        limiter.record_failure(key, now=1.0)
    limiter.record_failure("a", now=2.0)  # "a" is now the most recently active
    limiter.record_failure("d", now=3.0)  # table full: "b" (least recent) goes
    assert set(limiter._failures) == {"a", "c", "d"}


def test_limiter_sweeps_expired_keys() -> None:
    limiter = FailureLimiter(max_failures=3, window_seconds=10, max_keys=10_000)
    for i in range(300):
        limiter.record_failure(f"old{i}", now=float(i % 5))
    for i in range(300):  # well after the window: a sweep removes all the old keys
        limiter.record_failure(f"new{i}", now=1000.0)
    assert all(key.startswith("new") for key in limiter._failures)


def test_limiter_supports_a_higher_per_address_limit() -> None:
    limiter = FailureLimiter(max_failures=3, window_seconds=60)
    for i in range(10):
        limiter.record_failure("1.2.3.4|*", now=float(i), limit=15)
    assert not limiter.is_blocked("1.2.3.4|*", now=11.0, limit=15)
    for i in range(5):
        limiter.record_failure("1.2.3.4|*", now=12.0 + i, limit=15)
    assert limiter.is_blocked("1.2.3.4|*", now=20.0, limit=15)


def test_limiter_rejects_invalid_configuration() -> None:
    with pytest.raises(ValueError):
        FailureLimiter(max_failures=0, window_seconds=60)


def test_failure_limiter_blocks_then_expires() -> None:
    limiter = FailureLimiter(max_failures=3, window_seconds=60)
    for second in range(3):
        assert not limiter.is_blocked("k", now=float(second))
        limiter.record_failure("k", now=float(second))
    assert limiter.is_blocked("k", now=10.0)
    assert not limiter.is_blocked("other", now=10.0)
    assert not limiter.is_blocked("k", now=100.0)  # window passed
    limiter.record_failure("k", now=101.0)
    limiter.reset("k")
    assert not limiter.is_blocked("k", now=102.0)
