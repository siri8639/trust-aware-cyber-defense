"""User account operations shared by the API and the CLI.

Uniqueness is enforced by case-insensitive unique indexes in the database, so
two concurrent registrations of the same name cannot both succeed: the loser's
insert fails inside a savepoint and is reported as a 409, not a server error.
"""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.security import hash_password, password_problems
from app.models import User
from app.models.enums import UserRole
from app.services.audit import append_audit

def _already_registered() -> AppError:
    return AppError(409, "already_registered", "That username or email is already registered.")


def create_user(
    session: Session, *, username: str, email: str, password: str, role: UserRole,
    audit_action: str, actor_id: int | None = None,
) -> User:
    problems = password_problems(password, username)
    if problems:
        raise AppError(422, "weak_password", "The password does not meet the policy.",
                       [{"field": "password", "message": problem} for problem in problems])
    email = email.lower()
    taken = session.scalar(
        select(func.count()).select_from(User).where(
            (func.lower(User.username) == username.lower()) | (func.lower(User.email) == email)
        )
    )
    if taken:
        raise _already_registered()
    user = User(username=username, email=email, password_hash=hash_password(password), role=role)
    try:
        with session.begin_nested():
            session.add(user)
            session.flush()
    except IntegrityError:
        # Lost a race with a concurrent registration of the same name or email.
        raise _already_registered() from None
    append_audit(session, action=audit_action, user_id=actor_id or user.id, entity_type="user",
                 entity_id=user.id, details={"username": user.username, "role": user.role.value})
    return user


def set_user_active(session: Session, *, admin: User, user_id: int, active: bool) -> User:
    if user_id == admin.id:
        raise AppError(409, "own_account", "You cannot deactivate or reactivate your own account.")
    user = session.get(User, user_id)
    if user is None:
        raise AppError(404, "user_not_found", "No user with that id.")
    if user.is_active != active:
        user.is_active = active
        append_audit(session, action="auth.user_reactivated" if active else "auth.user_deactivated",
                     user_id=admin.id, entity_type="user", entity_id=user.id,
                     details={"username": user.username})
        session.flush()
    return user
