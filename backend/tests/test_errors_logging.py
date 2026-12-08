"""Uniform error responses, request ids and secret scrubbing in logs."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.logging import ScrubbingJsonFormatter, scrub_text, setup_logging
from app.main import create_app

SettingsFactory = Callable[..., Settings]


@pytest.fixture
def client(make_settings: SettingsFactory) -> TestClient:
    app = create_app(make_settings())

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("database password=hunter2 leaked in an exception")

    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


def test_not_found_uses_error_shape(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    error = response.json()["error"]
    assert error["code"] == "not_found"
    assert error["request_id"] == response.headers["X-Request-ID"]


def test_validation_errors_name_fields_without_echoing_values(client: TestClient) -> None:
    response = client.post("/api/v1/auth/register", json={"username": "x", "email": "secret-value@", "password": ""})
    assert response.status_code == 422
    body = response.json()["error"]
    assert body["code"] == "validation_error"
    assert {detail["field"] for detail in body["details"]} == {"username", "email", "password"}
    assert "secret-value" not in response.text


def test_unhandled_error_is_generic_and_logged_without_secrets(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger="tacd.errors"):
        response = client.get("/boom", headers={"X-Request-ID": "trace-12345678"})
    assert response.status_code == 500
    body = response.json()["error"]
    assert body["code"] == "internal_error"
    assert body["request_id"] == "trace-12345678"
    assert "hunter2" not in response.text and "RuntimeError" not in response.text
    assert response.headers["X-Request-ID"] == "trace-12345678"
    assert any(record.exc_info for record in caplog.records)


def test_invalid_incoming_request_id_is_replaced(client: TestClient) -> None:
    response = client.get("/api/v1/system/live", headers={"X-Request-ID": "bad id with spaces"})
    assert response.headers["X-Request-ID"] != "bad id with spaces"
    assert len(response.headers["X-Request-ID"]) == 36


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("Authorization: Bearer abc.def-ghi", "abc.def-ghi"),
        ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_part-1", "eyJhbGciOiJIUzI1NiJ9"),
        ("postgresql+psycopg://tacd:pg-pass-123@localhost/db", "pg-pass-123"),
        ("password=hunter2&next=1", "hunter2"),
        ("{'api_key': 'k-123'}", "k-123"),
        ('{"NEO4J_PASSWORD": "neo-pass"}', "neo-pass"),
        ("vt_api-key: abc999", "abc999"),
    ],
)
def test_scrub_text_patterns(raw: str, leaked: str) -> None:
    assert leaked not in scrub_text(raw)


def test_json_formatter_scrubs_configured_secrets_and_adds_fields(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    formatter = ScrubbingJsonFormatter(settings.secret_values())
    record = logging.LogRecord("tacd.test", logging.INFO, __file__, 1,
                               "connecting with %s", ("test-postgres-password",), None)
    line = json.loads(formatter.format(record))
    assert line["level"] == "INFO" and line["logger"] == "tacd.test"
    assert "test-postgres-password" not in line["message"]
    assert "request_id" in line


def test_log_file_is_written_and_scrubbed(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    setup_logging(settings)
    logging.getLogger("tacd.test").warning("jwt is %s", settings.jwt_secret.get_secret_value())
    for handler in logging.getLogger().handlers:
        handler.flush()
    content = (settings.log_dir / "app.log").read_text(encoding="utf-8")
    assert "jwt is ***" in content
    assert settings.jwt_secret.get_secret_value() not in content
