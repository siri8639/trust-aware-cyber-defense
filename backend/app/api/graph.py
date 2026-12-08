"""Knowledge graph and knowledge-base API (design: API table, "Knowledge graph /graph"; RAG).

  GET  /graph/neighbourhood?address=&depth=   edges around an IP               Viewer (masked)
  GET  /graph/path?source=&target=            shortest path between two IPs     Analyst
  POST /graph/project/{alert_id}              write an alert into the graph     Analyst
  GET  /graph/status                          Neo4j availability                Viewer
  GET  /knowledge/status                      ChromaDB and manifest             Viewer
  GET  /knowledge/search?q=                   passages with document/section    Analyst
  GET  /knowledge/alerts/{alert_id}           retrieval for one alert           Analyst
When a store is down the routes answer 503 with the reason (degraded mode), never empty data.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.agents.trust_agent import latest_assessment
from app.api.deps import ROLE_RANK, get_settings_dep, require_role
from app.config import Settings
from app.core.errors import AppError
from app.database import get_db
from app.graph.projection import GraphStore, GraphUnavailable
from app.knowledge.sources import read_manifest, retrieve_for_alert
from app.knowledge.store import KnowledgeStore, KnowledgeUnavailable
from app.models import Alert, User
from app.models.enums import UserRole
from app.schemas.monitoring import mask_values
from app.services.audit import append_audit

graph_router = APIRouter(prefix="/graph", tags=["graph"])
knowledge_router = APIRouter(prefix="/knowledge", tags=["knowledge"])
viewer = require_role(UserRole.VIEWER)
analyst = require_role(UserRole.ANALYST)


def graph_store(request: Request) -> GraphStore:
    return request.app.state.graph_store


def knowledge_store(request: Request) -> KnowledgeStore:
    return request.app.state.knowledge_store


def _address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise AppError(422, "invalid_ip", f"'{value}' is not an IP address") from None


def _degraded(error: Exception) -> AppError:
    return AppError(503, "store_unavailable", str(error))


@graph_router.get("/neighbourhood")
def neighbourhood(address: str = Query(max_length=45), depth: int = Query(default=1, ge=1, le=2),
                  user: User = Depends(viewer), graph: GraphStore = Depends(graph_store)) -> dict[str, Any]:
    try:
        result = graph.neighbourhood(_address(address), depth)
    except GraphUnavailable as error:
        raise _degraded(error) from None
    return mask_values(result) if ROLE_RANK[user.role] < ROLE_RANK[UserRole.ANALYST] else result


@graph_router.get("/path")
def path(source: str = Query(max_length=45), target: str = Query(max_length=45), _: User = Depends(analyst),
         graph: GraphStore = Depends(graph_store)) -> dict[str, Any]:
    try:
        return graph.path(_address(source), _address(target))
    except GraphUnavailable as error:
        raise _degraded(error) from None


@graph_router.post("/project/{alert_id}")
def project(alert_id: int, user: User = Depends(analyst), db: Session = Depends(get_db),
            graph: GraphStore = Depends(graph_store)) -> dict[str, Any]:
    if db.get(Alert, alert_id) is None:
        raise AppError(404, "alert_not_found", "alert not found")
    try:
        written = graph.project_alert(db, alert_id)
    except GraphUnavailable as error:
        raise _degraded(error) from None
    append_audit(db, action="graph.projected", user_id=user.id, entity_type="alert", entity_id=alert_id, details=written)
    db.commit()
    return {"alert_id": alert_id, "written": written}


@graph_router.get("/status")
def graph_status(_: User = Depends(viewer), graph: GraphStore = Depends(graph_store)) -> dict[str, Any]:
    return graph.status()


@knowledge_router.get("/status")
def knowledge_status(_: User = Depends(viewer), store: KnowledgeStore = Depends(knowledge_store),
                     settings: Settings = Depends(get_settings_dep)) -> dict[str, Any]:
    return {**store.status(), "manifest": [{k: e[k] for k in ("document", "kind", "version", "licence", "chunks",
                                                              "sha256", "loaded_at")} for e in read_manifest(settings)]}


@knowledge_router.get("/search")
def search(q: str = Query(min_length=2, max_length=300), n: int = Query(default=5, ge=1, le=20),
           _: User = Depends(analyst), store: KnowledgeStore = Depends(knowledge_store)) -> list[dict[str, Any]]:
    try:
        return [p.__dict__ for p in store.search(q, n)]
    except KnowledgeUnavailable as error:
        raise _degraded(error) from None


@knowledge_router.get("/alerts/{alert_id}")
def for_alert(alert_id: int, _: User = Depends(analyst), db: Session = Depends(get_db),
              store: KnowledgeStore = Depends(knowledge_store)) -> dict[str, Any]:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise AppError(404, "alert_not_found", "alert not found")
    from datetime import datetime, timezone
    assessment = latest_assessment(db, alert_id, datetime.now(timezone.utc)) or {}
    return retrieve_for_alert(store, alert.attack_type.value, assessment.get("techniques", []))
