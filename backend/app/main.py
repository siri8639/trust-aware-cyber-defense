"""FastAPI application factory.

Run from the backend folder:
    uvicorn app.main:create_app --factory --reload --port 8000
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.detection import router as detection_router
from app.api.intel import router as intel_router
from app.api.trust import router as trust_router
from app.api.response import router as response_router
from app.api.incidents import router as incidents_router
from app.api.reports import router as reports_router
from app.api.graph import graph_router, knowledge_router
from app.api.workflow import agents_router, router as workflow_router
from app.api.dashboard import router as dashboard_router
from app.api.live import EventBus, router as live_router
from app.workflow.graph import Workflow
from app.graph.projection import GraphStore
from app.knowledge.store import KnowledgeStore
from app.api.monitoring import router as monitoring_router
from app.api.system import router as system_router
from app.config import ConfigurationError, Settings, get_settings
from app.core.errors import RequestContextMiddleware, register_error_handlers
from app.core.logging import setup_logging
from app.core.rate_limit import FailureLimiter
from app.database import build_engine, build_session_factory
from app.services.db_roles import check_app_role_privileges
from app.services.ingestion import IngestionRunner, mark_interrupted_jobs
from app.trust.config import TrustConfig, TrustConfigError, load_trust_config, sync_weight_set

logger = logging.getLogger("tacd")


def _check_database_role(app: FastAPI, settings: Settings) -> None:
    """Log (never hide) a mismatch between the API's database role and the least-privilege policy."""
    if not settings.uses_app_role:
        logger.warning("API is connecting as the database owner; set POSTGRES_APP_USER/POSTGRES_APP_PASSWORD "
                       "and run `python -m app.cli provision-app-role` (required in production)")
        return
    try:
        with app.state.engine.connect() as conn:
            result = check_app_role_privileges(conn, settings.postgres_app_user or "")
    except SQLAlchemyError as error:
        logger.error("could not check database role privileges: %s", type(error).__name__)
        return
    for problem in result.problems:
        logger.error("database role policy: %s", problem)


def _recover_ingestion_jobs(app: FastAPI) -> None:
    """Jobs left pending or processing by a previous run are marked failed; they can be reprocessed."""
    try:
        with app.state.session_factory() as session:
            count = mark_interrupted_jobs(session)
    except SQLAlchemyError as error:
        logger.error("could not check for interrupted ingestion jobs: %s", type(error).__name__)
        return
    if count:
        logger.warning("%d ingestion job(s) were interrupted by the last shutdown and marked failed", count)


def _sync_trust_weights(app: FastAPI, config: TrustConfig) -> None:
    """Store the file's weight set as the active version. A changed used version is logged, never overwritten."""
    try:
        with app.state.session_factory() as session:
            sync_weight_set(session, config)
            session.commit()
    except TrustConfigError as error:
        logger.error("trust weights: %s", error)
    except SQLAlchemyError as error:
        logger.error("could not store the trust weight set: %s", type(error).__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    if settings is None:
        try:
            settings = get_settings()
        except ConfigurationError as error:
            raise SystemExit(str(error)) from None
    setup_logging(settings)
    # Invalid trust weights stop the backend before it serves anything (design: trust test case 10).
    try:
        trust_config = load_trust_config(Path(settings.trust_config_file) if settings.trust_config_file else None)
    except TrustConfigError as error:
        raise SystemExit(f"Trust settings: {error}") from None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.upload_dir.mkdir(parents=True, exist_ok=True)
        app.state.engine = build_engine(settings, as_app_role=True)
        app.state.session_factory = build_session_factory(app.state.engine)
        _check_database_role(app, settings)
        _recover_ingestion_jobs(app)
        _sync_trust_weights(app, trust_config)
        app.state.ingestion_runner = IngestionRunner(settings, app.state.session_factory)
        app.state.graph_store = GraphStore(settings)
        app.state.knowledge_store = KnowledgeStore(settings)
        app.state.event_bus = EventBus()
        app.state.publish_event = app.state.event_bus.publish
        app.state.workflow_factory = lambda: Workflow(
            settings, app.state.session_factory, graph=app.state.graph_store, knowledge=app.state.knowledge_store,
            intel_transport=getattr(app.state, "intel_transport", None),
            publish=lambda event: app.state.publish_event(event))
        logger.info(
            "started env=%s response_mode=%s llm=%s self_registration=%s",
            settings.app_env.value, settings.response_mode.value, settings.llm_provider.value,
            settings.allow_self_registration,
        )
        if settings.app_env.value == "production" and settings.allow_self_registration:
            logger.warning("self-registration is explicitly enabled in production")
        try:
            yield
        finally:
            app.state.ingestion_runner.shutdown()
            app.state.graph_store.close()
            app.state.engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        docs_url=f"{settings.api_prefix}/docs",
        openapi_url=f"{settings.api_prefix}/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    # Single-process, in-memory limiter: see app/core/rate_limit.py for its limits.
    app.state.login_limiter = FailureLimiter(
        settings.login_max_failures, settings.login_window_minutes * 60, settings.login_limiter_max_keys
    )

    register_error_handlers(app)
    # Added first, so it sits inside CORS: error responses still carry CORS headers.
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    for router in (system_router, auth_router, audit_router, monitoring_router, detection_router, intel_router, trust_router, response_router, incidents_router, reports_router, graph_router, knowledge_router,
                   workflow_router, agents_router, dashboard_router, live_router):
        app.include_router(router, prefix=settings.api_prefix)
    return app
