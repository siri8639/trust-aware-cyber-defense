"""Authentication and user management API.

Routes (under /api/v1/auth):
  POST  /register                  create a Viewer account (if self-registration is enabled)
  POST  /login                     form fields username + password -> bearer token
  POST  /logout                    revoke the current token
  GET   /me                        the signed-in user
  GET   /users                     list users (admin)
  PATCH /users/{id}/role           change a user's role (admin)
  POST  /users/{id}/deactivate     block sign-in and existing tokens (admin)
  POST  /users/{id}/reactivate     allow sign-in again (admin)
Every change and every login attempt is written to the audit log.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.core.rate_limit import FailureLimiter
from app.core.security import create_access_token, verify_password
from app.database import get_db
from app.models import RevokedToken, User
from app.models.enums import UserRole
from app.schemas.auth import RegisterRequest, RoleUpdate, TokenResponse, UserOut, UserPage
from app.services.audit import append_audit
from app.services.users import create_user, set_user_active

router = APIRouter(prefix="/auth", tags=["auth"])
INVALID_LOGIN = "Invalid username or password."
ADDRESS_LIMIT_FACTOR = 5  # one address may fail this many times more across all usernames


def _client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> User:
    if not settings.allow_self_registration:
        raise AppError(403, "registration_disabled", "Self-registration is disabled. Ask an administrator.")
    return create_user(db, username=body.username, email=body.email, password=body.password,
                       role=UserRole.VIEWER, audit_action="auth.register")


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings_dep),
) -> TokenResponse:
    address = _client_address(request)
    limiter: FailureLimiter = request.app.state.login_limiter
    user_key = f"{address}|{form.username.lower()}"
    address_key = f"{address}|*"
    address_limit = settings.login_max_failures * ADDRESS_LIMIT_FACTOR
    if limiter.is_blocked(user_key) or limiter.is_blocked(address_key, limit=address_limit):
        append_audit(db, action="auth.login_blocked", details={"username": form.username, "client": address})
        db.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(settings.login_window_minutes * 60)},
        )

    user = db.scalars(select(User).where(func.lower(User.username) == form.username.lower())).first()
    # verify_password runs even for unknown users so both failures take similar time.
    password_ok = verify_password(user.password_hash if user else None, form.password)
    if user is None or not password_ok or not user.is_active:
        limiter.record_failure(user_key)
        limiter.record_failure(address_key, limit=address_limit)
        append_audit(
            db, action="auth.login_failed", user_id=user.id if user else None,
            details={"username": form.username, "client": address,
                     "reason": "inactive" if user and password_ok else "bad_credentials"},
        )
        db.commit()  # keep the audit entry even though the request fails
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail=INVALID_LOGIN,
                            headers={"WWW-Authenticate": "Bearer"})

    limiter.reset(user_key)
    token, claims = create_access_token(user.id, user.role, settings)
    append_audit(db, action="auth.login", user_id=user.id, details={"client": address, "jti": claims.jti})
    return TokenResponse(
        access_token=token,
        expires_in=settings.access_token_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    claims = request.state.token_claims
    db.add(RevokedToken(jti=claims.jti, user_id=user.id, expires_at=claims.expires_at))
    append_audit(db, action="auth.logout", user_id=user.id, details={"jti": claims.jti})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user


@router.get("/users", response_model=UserPage)
def list_users(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    active: bool | None = Query(default=None, description="Filter by active status"),
    _: User = Depends(require_role(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserPage:
    query = select(User)
    if active is not None:
        query = query.where(User.is_active.is_(active))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    users = db.scalars(query.order_by(User.id).limit(limit).offset(offset)).all()
    return UserPage(items=[UserOut.model_validate(u) for u in users], total=total, limit=limit, offset=offset)


@router.patch("/users/{user_id}/role", response_model=UserOut)
def change_role(
    user_id: int,
    body: RoleUpdate,
    admin: User = Depends(require_role(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> User:
    if user_id == admin.id:
        raise AppError(409, "own_role", "You cannot change your own role.")
    target = db.get(User, user_id)
    if target is None:
        raise AppError(404, "user_not_found", "No user with that id.")
    previous = target.role
    target.role = body.role
    append_audit(db, action="auth.role_changed", user_id=admin.id, entity_type="user", entity_id=target.id,
                 details={"from": previous.value, "to": body.role.value})
    db.flush()
    return target


@router.post("/users/{user_id}/deactivate", response_model=UserOut)
def deactivate_user(
    user_id: int, admin: User = Depends(require_role(UserRole.ADMIN)), db: Session = Depends(get_db),
) -> User:
    """The user's existing tokens stop working on their next request (status is read per request)."""
    return set_user_active(db, admin=admin, user_id=user_id, active=False)


@router.post("/users/{user_id}/reactivate", response_model=UserOut)
def reactivate_user(
    user_id: int, admin: User = Depends(require_role(UserRole.ADMIN)), db: Session = Depends(get_db),
) -> User:
    return set_user_active(db, admin=admin, user_id=user_id, active=True)
