"""Application configuration.

All settings come from environment variables or the project-root ``.env`` file.
Settings are validated once at startup; the application refuses to start with
missing, placeholder or unsafe values. Error messages never include secret values.
"""

from __future__ import annotations

import re
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any

from urllib.parse import quote, quote_plus

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

# backend/app/config.py -> parents[2] is the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"
DEFAULT_UPLOAD_DIR = PROJECT_ROOT / "data" / "uploads"
DEFAULT_LOG_DIR = PROJECT_ROOT / "data" / "logs"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "data" / "models"
DEFAULT_REPORT_DIR = PROJECT_ROOT / "data" / "reports"

# Every value in .env.example that must be replaced contains this marker.
PLACEHOLDER_MARKER = "CHANGE_ME"
MIN_JWT_SECRET_LENGTH = 32
MIN_NEO4J_PASSWORD_LENGTH = 8  # Neo4j rejects shorter initial passwords.
MIN_DB_PASSWORD_LENGTH = 8


class AppEnv(str, Enum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ResponseMode(str, Enum):
    """How the Response agent treats actions. Simulation is the safe default."""

    SIMULATION = "simulation"
    DRY_RUN = "dry_run"
    AUTHORIZED = "authorized"


class LLMProvider(str, Enum):
    NONE = "none"
    OLLAMA = "ollama"
    ANTHROPIC = "anthropic"


class ConfigurationError(Exception):
    """Raised when settings are invalid. The message is safe to print."""


def _reject_placeholder(value: str, field_name: str) -> None:
    if PLACEHOLDER_MARKER in value:
        raise ValueError(f"{field_name} still contains the {PLACEHOLDER_MARKER} placeholder from .env.example")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "Trust-Aware Multi-Agent Cyber Defense System"
    app_env: AppEnv = AppEnv.DEVELOPMENT
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173"

    # Security
    jwt_secret: SecretStr
    access_token_minutes: int = Field(default=30, ge=5, le=1440)
    # Self-registration creates Viewer accounts only; admins grant higher roles.
    # Unset (blank) means: allowed in development and test, disabled in production.
    allow_self_registration: bool | None = None
    # Failed logins allowed per username and client address within the window.
    # Each client address is also capped at 5x this across all usernames.
    login_max_failures: int = Field(default=10, ge=3, le=100)
    login_window_minutes: int = Field(default=15, ge=1, le=1440)
    # Upper bound on keys the in-memory login limiter tracks (bounds its memory use).
    login_limiter_max_keys: int = Field(default=10_000, ge=100, le=1_000_000)

    # Logging
    log_dir: Path = DEFAULT_LOG_DIR
    log_format: str = "json"

    # Retention, in days (provisional defaults from the Phase 1 design)
    retention_raw_upload_days: int = Field(default=30, ge=1)
    retention_event_raw_data_days: int = Field(default=90, ge=1)
    retention_records_days: int = Field(default=365, ge=30)
    retention_audit_days: int = Field(default=365, ge=30)
    retention_app_log_days: int = Field(default=14, ge=1, le=365)

    # PostgreSQL (source of truth). The URL is built from these parts so that
    # docker compose and the backend share one set of values.
    postgres_user: str
    postgres_password: SecretStr
    postgres_db: str
    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    # Least-privilege role the running API connects as (design: Auditability). It may only
    # INSERT into the audit tables and cannot alter tables or disable triggers. Migrations,
    # retention and other CLI maintenance keep using the owner account above.
    # Create or refresh it with: python -m app.cli provision-app-role
    postgres_app_user: str | None = None
    postgres_app_password: SecretStr | None = None

    # Neo4j (derived knowledge graph)
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: SecretStr

    # ChromaDB (derived vector store). http = the Docker service (design); embedded = a local folder
    # (no server, so the server CVEs in docs/security_deployment.md section 7 do not apply).
    chroma_host: str = "localhost"
    chroma_port: int = Field(default=8100, ge=1, le=65535)
    chroma_mode: str = Field(default="http", pattern="^(http|embedded)$")
    chroma_path: Path = PROJECT_ROOT / "data" / "chroma"
    # minilm = Chroma's built-in local MiniLM model (design; downloads ~80 MB once, then offline);
    # hashing = lexical character n-gram embeddings, fully offline, weaker on meaning.
    embedding_model: str = Field(default="minilm", pattern="^(minilm|hashing)$")
    # Knowledge-base sources and their manifest (versions, licences, hashes).
    kb_dir: Path = PROJECT_ROOT / "data" / "kb"

    # Uploads (private folder, never served by the web server)
    upload_dir: Path = DEFAULT_UPLOAD_DIR
    max_pcap_upload_mb: int = Field(default=200, ge=1, le=2048)
    max_log_upload_mb: int = Field(default=100, ge=1, le=2048)
    # Further ingestion limits (provisional defaults from the design's privacy section).
    max_json_body_mb: int = Field(default=5, ge=1, le=100)
    max_json_events: int = Field(default=10_000, ge=1, le=1_000_000)
    max_events_per_job: int = Field(default=2_000_000, ge=1)
    parser_cpu_seconds: int = Field(default=120, ge=1, le=3600)
    parser_memory_mb: int = Field(default=1024, ge=128, le=16_384)
    max_concurrent_ingestion_jobs: int = Field(default=2, ge=1, le=16)
    uploads_per_user_per_hour: int = Field(default=10, ge=1, le=1000)
    # PCAP flow assembly: idle timeout before a flow is closed, and the cap on open flows.
    pcap_flow_idle_seconds: int = Field(default=60, ge=1, le=3600)
    pcap_max_open_flows: int = Field(default=200_000, ge=1000)

    # Threat detection
    # Comma-separated IP addresses or CIDR ranges whose alerts get one severity level more.
    critical_assets: str = ""
    # Leave empty for the shipped rule file (app/detection/rules.yaml).
    detection_rules_file: Path | None = None
    # A run over more events than this is refused (narrow the window) rather than cut short.
    detection_max_events: int = Field(default=2_000_000, ge=1)
    # ML detector: trained model artifacts (named by their SHA-256) and the active model's model_versions id.
    # Leave ML_MODEL_ID empty until a model has been trained; the ML detector then reports "unavailable".
    model_dir: Path = DEFAULT_MODEL_DIR
    # Generated reports (private folder; downloads go through the audited API only).
    report_dir: Path = DEFAULT_REPORT_DIR
    # Trust engine settings file; empty = the shipped app/trust/trust.yaml.
    trust_config_file: Path | None = None
    ml_model_id: int | None = Field(default=None, ge=1)

    # Health checks
    health_check_timeout_seconds: float = Field(default=3.0, gt=0, le=30)

    # Response safety
    response_mode: ResponseMode = ResponseMode.SIMULATION
    response_execution_enabled: bool = False
    # Authorized execution also needs: a target inside these lab ranges, admin approval, a target that is
    # not protected, and a configured executor (design: "Response modes"). Comma-separated IPs or CIDRs.
    response_lab_cidrs: str = ""
    # Never acted on (gateway, DNS, this server). Loopback is always protected.
    response_protected_targets: str = ""
    # none | docker_iptables (runs iptables inside the named lab container only)
    response_executor: str = Field(default="none", pattern="^(none|docker_iptables)$")
    response_executor_container: str = Field(default="", pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$|^$")

    # Optional integrations
    llm_provider: LLMProvider = LLMProvider.NONE
    ollama_base_url: str = "http://localhost:11434"
    anthropic_api_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
    # Threat intelligence: live lookups need network access. Off: every provider uses its mock
    # (VirusTotal, OTX) or is reported unavailable (NVD). Providers without an API key use mocks.
    intel_live_enabled: bool = True
    intel_timeout_seconds: float = Field(default=5.0, gt=0, le=30)

    @field_validator("detection_rules_file", "ml_model_id", "trust_config_file", mode="before")
    @classmethod
    def _blank_is_none(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("model_dir", "report_dir", "chroma_path", "kb_dir", mode="before")
    @classmethod
    def _default_model_dir(cls, value: Any, info: Any) -> Any:
        defaults = {"model_dir": DEFAULT_MODEL_DIR, "report_dir": DEFAULT_REPORT_DIR,
                    "chroma_path": PROJECT_ROOT / "data" / "chroma", "kb_dir": PROJECT_ROOT / "data" / "kb"}
        return defaults[info.field_name] if value is None or (isinstance(value, str) and not value.strip()) else value

    @field_validator("critical_assets", "response_lab_cidrs", "response_protected_targets")
    @classmethod
    def _valid_assets(cls, value: str) -> str:
        import ipaddress
        for item in (v.strip() for v in value.split(",")):
            if item:
                try:
                    ipaddress.ip_network(item, strict=False)
                except ValueError:
                    raise ValueError(f"'{item}' is not an IP address or CIDR range") from None
        return value

    @field_validator("upload_dir", "log_dir", mode="before")
    @classmethod
    def _default_dir_when_blank(cls, value: Any, info: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return DEFAULT_UPLOAD_DIR if info.field_name == "upload_dir" else DEFAULT_LOG_DIR
        return value

    @field_validator("log_format")
    @classmethod
    def _valid_log_format(cls, value: str) -> str:
        if value.lower() not in {"json", "text"}:
            raise ValueError("must be json or text")
        return value.lower()

    @field_validator("anthropic_api_key", "virustotal_api_key", "otx_api_key", "allow_self_registration",
                     "postgres_app_user", "postgres_app_password", mode="before")
    @classmethod
    def _blank_optional_value_is_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("log_level")
    @classmethod
    def _valid_log_level(cls, value: str) -> str:
        level = value.upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL")
        return level

    @field_validator("jwt_secret")
    @classmethod
    def _strong_jwt_secret(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        _reject_placeholder(raw, "JWT_SECRET")
        if len(raw) < MIN_JWT_SECRET_LENGTH:
            raise ValueError(f"JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters")
        return value

    @field_validator("postgres_password")
    @classmethod
    def _valid_postgres_password(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        _reject_placeholder(raw, "POSTGRES_PASSWORD")
        if len(raw) < MIN_DB_PASSWORD_LENGTH:
            raise ValueError(f"POSTGRES_PASSWORD must be at least {MIN_DB_PASSWORD_LENGTH} characters")
        return value

    @field_validator("postgres_app_password")
    @classmethod
    def _valid_app_password(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            raw = value.get_secret_value()
            _reject_placeholder(raw, "POSTGRES_APP_PASSWORD")
            if len(raw) < MIN_DB_PASSWORD_LENGTH:
                raise ValueError(f"POSTGRES_APP_PASSWORD must be at least {MIN_DB_PASSWORD_LENGTH} characters")
        return value

    @field_validator("neo4j_password")
    @classmethod
    def _valid_neo4j_password(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        _reject_placeholder(raw, "NEO4J_PASSWORD")
        if len(raw) < MIN_NEO4J_PASSWORD_LENGTH:
            raise ValueError(f"NEO4J_PASSWORD must be at least {MIN_NEO4J_PASSWORD_LENGTH} characters")
        return value

    @model_validator(mode="after")
    def _cross_field_rules(self) -> "Settings":
        if self.response_mode is ResponseMode.AUTHORIZED and not self.response_execution_enabled:
            raise ValueError("RESPONSE_MODE=authorized requires RESPONSE_EXECUTION_ENABLED=true")
        if self.llm_provider is LLMProvider.ANTHROPIC and self.anthropic_api_key is None:
            raise ValueError("LLM_PROVIDER=anthropic requires ANTHROPIC_API_KEY")
        if self.allow_self_registration is None:
            self.allow_self_registration = self.app_env is not AppEnv.PRODUCTION
        if (self.postgres_app_user is None) != (self.postgres_app_password is None):
            raise ValueError("POSTGRES_APP_USER and POSTGRES_APP_PASSWORD must be set together")
        if self.postgres_app_user is not None:
            if self.postgres_app_user == self.postgres_user:
                raise ValueError("POSTGRES_APP_USER must differ from POSTGRES_USER (the owner account)")
            if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", self.postgres_app_user):
                raise ValueError("POSTGRES_APP_USER must be lowercase letters, digits and underscores")
        elif self.app_env is AppEnv.PRODUCTION:
            raise ValueError("APP_ENV=production requires POSTGRES_APP_USER and POSTGRES_APP_PASSWORD "
                             "(the API must not connect as the database owner)")
        return self

    @property
    def uses_app_role(self) -> bool:
        return self.postgres_app_user is not None

    @property
    def app_database_url(self) -> URL:
        """URL the running API uses: the least-privilege role when configured, else the owner."""
        if self.postgres_app_user is None or self.postgres_app_password is None:
            return self.database_url
        return self.database_url.set(
            username=self.postgres_app_user, password=self.postgres_app_password.get_secret_value()
        )

    @property
    def database_url(self) -> URL:
        """SQLAlchemy URL built from parts, so reserved characters in the password
        (@ : / ? # % and so on) are escaped correctly. str(url) masks the password."""
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )

    @property
    def audit_archive_dir(self) -> Path:
        """Exported audit rows from the retention job; sits beside the log folder (data/audit_archive)."""
        return self.log_dir.parent / "audit_archive"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def secret_values(self) -> list[str]:
        """All configured secret strings, used to scrub them from error text."""
        secrets = [self.jwt_secret, self.postgres_password, self.postgres_app_password, self.neo4j_password,
                   self.anthropic_api_key, self.virustotal_api_key, self.otx_api_key, self.nvd_api_key]
        values: list[str] = []
        for secret in secrets:
            raw = secret.get_secret_value() if secret is not None else ""
            if raw:
                # Also catch the URL-encoded forms a driver error might print.
                values.extend(dict.fromkeys([raw, quote(raw, safe=""), quote_plus(raw)]))
        return values


def load_settings(**overrides: Any) -> Settings:
    """Build settings, converting validation failures into a readable, secret-free error."""
    try:
        return Settings(**overrides)
    except ValidationError as exc:
        lines = []
        for error in exc.errors(include_input=False, include_url=False):
            location = ".".join(str(part) for part in error["loc"]).upper() or "SETTINGS"
            lines.append(f"- {location}: {error['msg']}")
        raise ConfigurationError(
            "Invalid configuration (check your .env file):\n" + "\n".join(lines)
        ) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
