"""Health checks for the three data stores.

Each check runs in a worker thread with a timeout, so one slow or dead service
cannot block the others. Failures are reported per service; error text is
truncated and scrubbed of configured secrets before it leaves this module.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import Engine, text

from app import __version__
from app.config import Settings

CheckFn = Callable[[], None]
MAX_DETAIL_LENGTH = 200


class ServiceStatus(str, Enum):
    OK = "ok"
    UNAVAILABLE = "unavailable"


class ServiceHealth(BaseModel):
    name: str
    status: ServiceStatus
    latency_ms: float | None
    detail: str


class HealthReport(BaseModel):
    status: Literal["ok", "degraded"]
    app: str
    version: str
    environment: str
    checked_at: datetime
    services: list[ServiceHealth]


def scrub(message: str, secrets: list[str]) -> str:
    """Remove secret values and cap length so errors are safe to return."""
    for secret in secrets:
        message = message.replace(secret, "***")
    message = " ".join(message.split())  # collapse newlines from driver messages
    if len(message) > MAX_DETAIL_LENGTH:
        message = message[: MAX_DETAIL_LENGTH - 3] + "..."
    return message


def postgres_check(engine: Engine) -> CheckFn:
    def check() -> None:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

    return check


def neo4j_check(settings: Settings) -> CheckFn:
    def check() -> None:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(
            settings.neo4j_uri,
            auth=(settings.neo4j_user, settings.neo4j_password.get_secret_value()),
            connection_timeout=settings.health_check_timeout_seconds,
        )
        try:
            driver.verify_connectivity()
        finally:
            driver.close()

    return check


def chroma_check(settings: Settings) -> CheckFn:
    def check() -> None:
        import chromadb
        from chromadb.config import Settings as ChromaSettings

        client = chromadb.HttpClient(
            host=settings.chroma_host,
            port=settings.chroma_port,
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        client.heartbeat()

    return check


def default_checks(settings: Settings, engine: Engine) -> dict[str, CheckFn]:
    return {
        "postgres": postgres_check(engine),
        "neo4j": neo4j_check(settings),
        "chromadb": chroma_check(settings),
    }


async def _run_check(name: str, check: CheckFn, timeout: float, secrets: list[str]) -> ServiceHealth:
    started = time.perf_counter()
    try:
        await asyncio.wait_for(asyncio.to_thread(check), timeout=timeout)
    except TimeoutError:
        return ServiceHealth(
            name=name,
            status=ServiceStatus.UNAVAILABLE,
            latency_ms=None,
            detail=f"no response within {timeout:g} s",
        )
    except Exception as exc:  # noqa: BLE001 - every failure must be reported, not raised
        return ServiceHealth(
            name=name,
            status=ServiceStatus.UNAVAILABLE,
            latency_ms=None,
            detail=scrub(f"{type(exc).__name__}: {exc}", secrets),
        )
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
    return ServiceHealth(name=name, status=ServiceStatus.OK, latency_ms=elapsed_ms, detail="reachable")


async def collect_health(settings: Settings, checks: Mapping[str, CheckFn]) -> HealthReport:
    secrets = settings.secret_values()
    results = await asyncio.gather(
        *(
            _run_check(name, check, settings.health_check_timeout_seconds, secrets)
            for name, check in checks.items()
        )
    )
    overall: Literal["ok", "degraded"] = (
        "ok" if all(result.status is ServiceStatus.OK for result in results) else "degraded"
    )
    return HealthReport(
        status=overall,
        app=settings.app_name,
        version=__version__,
        environment=settings.app_env.value,
        checked_at=datetime.now(timezone.utc),
        services=list(results),
    )
