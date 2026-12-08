"""System API: liveness and dependency health.

/system/live answers as long as the process runs.
/system/health checks PostgreSQL, Neo4j and ChromaDB. It always returns HTTP 200
with an overall status of "ok" or "degraded", so callers can read which service
failed instead of getting a bare error code.
"""

from __future__ import annotations

from collections.abc import Mapping

from fastapi import APIRouter, Depends, Request

from app.config import Settings
from app.services.health import CheckFn, HealthReport, collect_health, default_checks

router = APIRouter(prefix="/system", tags=["system"])


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_health_checks(request: Request) -> Mapping[str, CheckFn]:
    return default_checks(request.app.state.settings, request.app.state.engine)


@router.get("/live")
async def live() -> dict[str, str]:
    return {"status": "alive"}


@router.get("/health", response_model=HealthReport)
async def health(
    settings: Settings = Depends(get_app_settings),
    checks: Mapping[str, CheckFn] = Depends(get_health_checks),
) -> HealthReport:
    return await collect_health(settings, checks)
