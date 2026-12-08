"""Health endpoint behaviour, with simulated and (optionally) real services."""

from __future__ import annotations

import time
from collections.abc import Callable

from fastapi.testclient import TestClient

from app.services.health import MAX_DETAIL_LENGTH, scrub

ClientFactory = Callable[..., TestClient]


def _ok() -> None:
    return None


def test_live_endpoint(client_with_checks: ClientFactory) -> None:
    client = client_with_checks({})
    response = client.get("/api/v1/system/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_all_services_ok(client_with_checks: ClientFactory) -> None:
    client = client_with_checks({"postgres": _ok, "neo4j": _ok, "chromadb": _ok})
    body = client.get("/api/v1/system/health").json()
    assert body["status"] == "ok"
    assert body["environment"] == "test"
    assert [s["status"] for s in body["services"]] == ["ok", "ok", "ok"]
    assert all(s["latency_ms"] is not None for s in body["services"])


def test_failed_service_degrades_and_hides_secrets(client_with_checks: ClientFactory) -> None:
    def failing_neo4j() -> None:
        raise ConnectionError("auth failed for password test-neo4j-password at bolt://localhost:7687")

    client = client_with_checks({"postgres": _ok, "neo4j": failing_neo4j, "chromadb": _ok})
    response = client.get("/api/v1/system/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    neo4j = next(s for s in body["services"] if s["name"] == "neo4j")
    assert neo4j["status"] == "unavailable"
    assert neo4j["latency_ms"] is None
    assert neo4j["detail"].startswith("ConnectionError")
    assert "test-neo4j-password" not in response.text
    assert "***" in neo4j["detail"]


def test_slow_service_times_out(client_with_checks: ClientFactory) -> None:
    def slow() -> None:
        time.sleep(1.5)

    client = client_with_checks({"postgres": _ok, "chromadb": slow}, health_check_timeout_seconds=0.3)
    started = time.perf_counter()
    body = client.get("/api/v1/system/health").json()
    assert time.perf_counter() - started < 1.4  # did not wait for the slow check
    chroma = next(s for s in body["services"] if s["name"] == "chromadb")
    assert chroma["status"] == "unavailable"
    assert "no response within 0.3 s" in chroma["detail"]


def test_upload_folder_is_created_on_startup(client_with_checks: ClientFactory) -> None:
    client = client_with_checks({})
    assert client.app.state.settings.upload_dir.is_dir()


def test_scrub_truncates_long_messages() -> None:
    message = scrub("x" * 500 + " secret-value", ["secret-value"])
    assert len(message) == MAX_DETAIL_LENGTH
    assert message.endswith("...")


def test_real_services(integration_enabled: None) -> None:
    """Runs only with TACD_INTEGRATION=1, against databases from the real .env file."""
    from app.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    with TestClient(create_app(get_settings())) as client:
        body = client.get("/api/v1/system/health").json()
    print("\n" + "\n".join(f"{s['name']:9} {s['status']:12} {s['detail']}" for s in body["services"]))
    assert {s["name"] for s in body["services"]} == {"postgres", "neo4j", "chromadb"}
    assert body["status"] == "ok", body
