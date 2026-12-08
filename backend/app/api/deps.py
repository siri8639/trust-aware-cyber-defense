"""Shared request dependencies: settings, database session, current user and role checks.

The role is always read from the database, not from the token, so a role change
or deactivation takes effect on the next request.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.security import InvalidTokenError, decode_access_token
from app.database import get_db
from app.models import RevokedToken, User
from app.models.enums import UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

ROLE_RANK = {UserRole.VIEWER: 1, UserRole.ANALYST: 2, UserRole.ADMIN: 3}
_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated or the session has expired.",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_current_user(
    request: Request,
    token: str | None = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> User:
    if not token:
        raise _UNAUTHENTICATED
    try:
        claims = decode_access_token(token, settings)
    except InvalidTokenError:
        raise _UNAUTHENTICATED from None
    if db.get(RevokedToken, claims.jti) is not None:
        raise _UNAUTHENTICATED
    user = db.get(User, claims.user_id)
    if user is None or not user.is_active:
        raise _UNAUTHENTICATED
    request.state.token_claims = claims
    return user


def require_role(minimum: UserRole) -> Callable[[User], User]:
    """Dependency factory: the user's role must be at least `minimum` (viewer < analyst < admin)."""

    def check(user: User = Depends(get_current_user)) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail=f"This action requires the {minimum.value} role.")
        return user

    return check
