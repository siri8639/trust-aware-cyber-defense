"""Startup configuration validation."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from sqlalchemy.engine import make_url

from app.database import build_engine
from app.config import (
    DEFAULT_LOG_DIR,
    DEFAULT_UPLOAD_DIR,
    ConfigurationError,
    LLMProvider,
    ResponseMode,
    Settings,
)

SettingsFactory = Callable[..., Settings]


def test_valid_settings_load_with_safe_defaults(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    assert settings.response_mode is ResponseMode.SIMULATION
    assert settings.response_execution_enabled is False
    assert settings.llm_provider is LLMProvider.NONE
    assert settings.database_url.drivername == "postgresql+psycopg"
    assert settings.database_url.username == "tacd_test"


RESERVED_PASSWORDS = [
    "p@ss:word/with?query#frag",
    "100%_sure&more=yes+plus",
    "space in it and 'quotes\"",
    "back\\slash[brackets]{braces}",
    "unicodé-密码-пароль",
]


@pytest.mark.parametrize("password", RESERVED_PASSWORDS)
def test_database_url_escapes_reserved_characters(make_settings: SettingsFactory, password: str) -> None:
    url = make_settings(postgres_password=password, postgres_db="tacd_main").database_url
    assert url.password == password
    assert url.host == "localhost" and url.port == 5432 and url.database == "tacd_main"
    # Round trip through the rendered string: SQLAlchemy must parse back the exact parts.
    parsed = make_url(url.render_as_string(hide_password=False))
    assert (parsed.username, parsed.password, parsed.host, parsed.database) == ("tacd_test", password, "localhost", "tacd_main")
    assert password not in str(url)  # str() masks the password


@pytest.mark.parametrize("password", RESERVED_PASSWORDS)
def test_engine_for_other_database_keeps_password(make_settings: SettingsFactory, password: str) -> None:
    engine = build_engine(make_settings(postgres_password=password), database="tacd_other")
    try:
        assert engine.url.password == password
        assert engine.url.database == "tacd_other"
    finally:
        engine.dispose()


def test_secret_values_include_url_encoded_forms(make_settings: SettingsFactory) -> None:
    values = make_settings(postgres_password="p@ss/word 1").secret_values()
    assert {"p@ss/word 1", "p%40ss%2Fword%201", "p%40ss%2Fword+1"} <= set(values)


@pytest.mark.parametrize(
    ("app_env", "configured", "expected"),
    [("development", None, True), ("test", None, True), ("production", None, False),
     ("production", "", False), ("production", True, True), ("development", False, False)],
)
def test_self_registration_default_depends_on_environment(
    make_settings: SettingsFactory, app_env: str, configured: object, expected: bool
) -> None:
    overrides: dict[str, object] = {"app_env": app_env}
    if app_env == "production":  # production also requires the least-privilege database role
        overrides.update(postgres_app_user="tacd_app", postgres_app_password="app-role-password-1")
    if configured is not None:
        overrides["allow_self_registration"] = configured
    assert make_settings(**overrides).allow_self_registration is expected


def test_secrets_do_not_appear_in_repr(make_settings: SettingsFactory) -> None:
    text = repr(make_settings())
    assert "test-jwt-secret-value" not in text
    assert "test-postgres-password" not in text
    assert "test-neo4j-password" not in text


def test_short_jwt_secret_is_rejected_without_echoing_it(make_settings: SettingsFactory) -> None:
    with pytest.raises(ConfigurationError) as caught:
        make_settings(jwt_secret="short-secret-xyz")
    message = str(caught.value)
    assert "JWT_SECRET" in message
    assert "short-secret-xyz" not in message


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("jwt_secret", "CHANGE_ME_generate_with_python_secrets_module"),
        ("postgres_password", "CHANGE_ME_postgres_password"),
        ("neo4j_password", "CHANGE_ME_neo4j_password"),
    ],
)
def test_placeholders_from_env_example_are_rejected(
    make_settings: SettingsFactory, field: str, value: str
) -> None:
    with pytest.raises(ConfigurationError, match="CHANGE_ME placeholder"):
        make_settings(**{field: value})


def test_short_neo4j_password_is_rejected(make_settings: SettingsFactory) -> None:
    with pytest.raises(ConfigurationError, match="NEO4J_PASSWORD must be at least 8"):
        make_settings(neo4j_password="short")


def test_missing_required_value_is_named(
    make_settings: SettingsFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ConfigurationError, match="JWT_SECRET"):
        make_settings(jwt_secret=None)


def test_authorized_mode_requires_execution_switch(make_settings: SettingsFactory) -> None:
    with pytest.raises(ConfigurationError, match="RESPONSE_EXECUTION_ENABLED"):
        make_settings(response_mode="authorized")
    settings = make_settings(response_mode="authorized", response_execution_enabled=True)
    assert settings.response_mode is ResponseMode.AUTHORIZED


def test_anthropic_provider_requires_key(make_settings: SettingsFactory) -> None:
    with pytest.raises(ConfigurationError, match="ANTHROPIC_API_KEY"):
        make_settings(llm_provider="anthropic")


def test_blank_optional_values_fall_back(make_settings: SettingsFactory) -> None:
    settings = make_settings(virustotal_api_key="", otx_api_key="  ", upload_dir="", log_dir="")
    assert settings.virustotal_api_key is None
    assert settings.otx_api_key is None
    assert settings.upload_dir == DEFAULT_UPLOAD_DIR
    assert settings.log_dir == DEFAULT_LOG_DIR
    assert settings.audit_archive_dir == DEFAULT_LOG_DIR.parent / "audit_archive"


def test_invalid_log_level_is_rejected(make_settings: SettingsFactory) -> None:
    with pytest.raises(ConfigurationError, match="LOG_LEVEL"):
        make_settings(log_level="verbose")


def test_cors_origins_are_split(make_settings: SettingsFactory) -> None:
    settings = make_settings(cors_origins="http://localhost:5173, http://127.0.0.1:5173")
    assert settings.cors_origin_list == ["http://localhost:5173", "http://127.0.0.1:5173"]


APP_ROLE = {"postgres_app_user": "tacd_app", "postgres_app_password": "app-role-password-1"}


def test_app_role_url_uses_its_own_credentials(make_settings: SettingsFactory) -> None:
    settings = make_settings(**APP_ROLE)
    assert settings.uses_app_role
    assert settings.app_database_url.username == "tacd_app"
    assert settings.app_database_url.password == "app-role-password-1"
    assert settings.database_url.username == "tacd_test"  # migrations and CLI stay on the owner
    assert "app-role-password-1" in settings.secret_values()


def test_without_app_role_the_api_falls_back_to_owner_outside_production(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    assert not settings.uses_app_role and settings.app_database_url == settings.database_url


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"postgres_app_user": "tacd_app"}, "must be set together"),
        ({"postgres_app_password": "app-role-password-1"}, "must be set together"),
        ({**APP_ROLE, "postgres_app_user": "tacd_test"}, "must differ from POSTGRES_USER"),
        ({**APP_ROLE, "postgres_app_user": "Bad-Name"}, "lowercase letters"),
        ({**APP_ROLE, "postgres_app_password": "CHANGE_ME_app_password"}, "CHANGE_ME placeholder"),
        ({**APP_ROLE, "postgres_app_password": "short"}, "at least 8"),
        ({"app_env": "production"}, "requires POSTGRES_APP_USER"),
    ],
)
def test_app_role_settings_are_validated(make_settings: SettingsFactory, overrides: dict, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        make_settings(**overrides)
