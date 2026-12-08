"""PostgreSQL engine and session handling.

The engine is created once per application (in the FastAPI lifespan) and stored
on app.state. Request handlers get a session through the get_db dependency,
which commits on success and rolls back on any error.
"""

from __future__ import annotations

import math
from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings


def build_engine(settings: Settings, database: str | None = None, *, as_app_role: bool = False) -> Engine:
    """Engine for the configured database, or another database on the same server.

    as_app_role=True connects as the least-privilege API role (when configured);
    the default is the owner account, used by migrations and maintenance commands.
    """
    url = settings.app_database_url if as_app_role else settings.database_url
    if database is not None:
        url = url.set(database=database)
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        # psycopg takes whole seconds; never wait longer than the health timeout.
        connect_args={
            "connect_timeout": max(1, math.ceil(settings.health_check_timeout_seconds)),
            # Every session works in UTC, so timestamps read back (and sent by the API) are UTC
            # whatever the server's own time zone is.
            "options": "-c timezone=UTC",
        },
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    session: Session = request.app.state.session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
