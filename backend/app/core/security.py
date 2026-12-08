"""Password hashing (Argon2id) and access tokens (JWT, HS256)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import Settings
from app.models.enums import UserRole

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
JWT_ALGORITHM = "HS256"
# A small list of passwords that meet the length rule but are still trivially guessed.
COMMON_PASSWORDS = frozenset({
    "password1234", "123456789012", "qwertyuiopas", "passwordpassword", "letmeinletmein",
    "adminadminadmin", "welcome12345", "iloveyou1234", "changeme1234", "administrator",
})

_hasher = PasswordHasher()  # Argon2id with the library's current recommended parameters
# Verified against when a username does not exist, so both paths take similar time.
_DUMMY_HASH = _hasher.hash("timing-equaliser-value-not-a-real-password")


class InvalidTokenError(Exception):
    """The token is missing, malformed, expired or signed with another key."""


def password_problems(password: str, username: str) -> list[str]:
    problems = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > PASSWORD_MAX_LENGTH:
        problems.append(f"must be at most {PASSWORD_MAX_LENGTH} characters")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    if password.lower() in COMMON_PASSWORDS or len(set(password)) < 4:
        problems.append("is too easy to guess")
    return problems


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """True only for a correct password. Never raises for bad input."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


@dataclass(frozen=True)
class TokenClaims:
    user_id: int
    role: UserRole
    jti: str
    expires_at: datetime


def create_access_token(user_id: int, role: UserRole, settings: Settings, now: datetime | None = None) -> tuple[str, TokenClaims]:
    # JWT times are whole seconds; truncate so the returned claims match the decoded token exactly.
    issued = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    expires = issued + timedelta(minutes=settings.access_token_minutes)
    claims = TokenClaims(user_id=user_id, role=role, jti=str(uuid.uuid4()), expires_at=expires)
    token = jwt.encode(
        {"sub": str(user_id), "role": role.value, "jti": claims.jti, "iat": issued, "exp": expires},
        settings.jwt_secret.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )
    return token, claims


def decode_access_token(token: str, settings: Settings) -> TokenClaims:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "role", "jti", "iat", "exp"]},
        )
        return TokenClaims(
            user_id=int(payload["sub"]),
            role=UserRole(payload["role"]),
            jti=str(payload["jti"]),
            expires_at=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
        )
    except (jwt.PyJWTError, ValueError, KeyError) as error:
        raise InvalidTokenError(type(error).__name__) from None
