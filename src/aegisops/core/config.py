"""Central Pydantic v2 settings and environment validation for AegisOps."""

from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
import re
import ssl
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_DIR = Path(__file__).resolve().parents[3]
_SCHEMA_NAME_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_SAFE_DEV_SECRET = "aegisops-dev-only-insecure-secret-change-before-staging-0000"


def _parse_str_list(raw: str) -> list[str]:
    """Parse either comma-separated strings or a JSON string array."""
    text = raw.strip()
    if not text:
        return []
    if text.startswith("["):
        parsed = json.loads(text)
        if not isinstance(parsed, list):
            raise ValueError("Expected JSON array of strings")
        return [str(item).strip() for item in parsed if str(item).strip()]
    return [part.strip() for part in text.split(",") if part.strip()]


def _normalize_asyncpg_url(raw_url: str) -> str:
    """Normalize Postgres DSNs to SQLAlchemy's postgresql+asyncpg scheme."""
    value = raw_url.strip()
    if value.startswith("postgres://"):
        return "postgresql+asyncpg://" + value[len("postgres://") :]
    if value.startswith("postgresql://"):
        return "postgresql+asyncpg://" + value[len("postgresql://") :]
    return value


def _to_sync_alembic_url(async_url: str) -> str:
    """Keep asyncpg dialect for Alembic async runner while stripping bad query params."""
    parsed = urlsplit(async_url)
    return urlunsplit(parsed)


class Settings(BaseSettings):
    """Validated application configuration loaded from process environment and .env."""

    model_config = SettingsConfigDict(
        env_file=_ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
        populate_by_name=True,
    )

    # Environment & HTTP API
    aegisops_env: Literal["development", "test", "staging", "production"] = Field(
        default="development",
        validation_alias=AliasChoices("AEGISOPS_ENV", "AEGISOPS_APP_ENV"),
    )
    aegisops_host: str = Field(
        default="127.0.0.1",
        validation_alias=AliasChoices("AEGISOPS_HOST", "AEGISOPS_API_HOST"),
    )
    aegisops_api_port: int = Field(default=8000, ge=1, le=65535)
    aegisops_demo_mode: bool = Field(default=True)
    aegisops_allowed_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173",
        validation_alias=AliasChoices(
            "AEGISOPS_ALLOWED_ORIGINS", "AEGISOPS_CORS_ALLOWED_ORIGINS"
        ),
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO"
    )

    # Supabase PostgreSQL / SQLAlchemy 2.x
    database_url: SecretStr = Field(
        default=SecretStr(
            "postgresql+asyncpg://aegisops:aegisops_dev_pw@127.0.0.1:5432/aegisops"
        )
    )
    migration_database_url: SecretStr | None = Field(default=None)
    database_schema: str = Field(
        default="aegisops",
        validation_alias=AliasChoices("DATABASE_SCHEMA", "AEGISOPS_DB_SCHEMA"),
    )
    database_ssl_mode: Literal[
        "disable", "prefer", "require", "verify-ca", "verify-full"
    ] = Field(
        default="disable",
        validation_alias=AliasChoices("DATABASE_SSL_MODE", "AEGISOPS_DB_SSL_MODE"),
    )
    database_ssl_ca_path: Path | None = Field(default=None)
    database_use_pgbouncer: bool = Field(default=False)
    supabase_url: str | None = Field(default=None)
    database_pool_size: int = Field(default=10, ge=1, le=100)
    database_max_overflow: int = Field(default=10, ge=0, le=100)
    database_statement_timeout_ms: int = Field(default=15000, ge=1000, le=120000)

    # Security & Cryptographic Approval Enforcement
    aegisops_jwt_secret: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices("AEGISOPS_JWT_SECRET", "AEGISOPS_AUTH_JWT_SECRET"),
    )
    aegisops_approval_hmac_secret: SecretStr = Field(default=SecretStr(""))
    aegisops_webhook_secret: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices(
            "AEGISOPS_WEBHOOK_SECRET", "AEGISOPS_WEBHOOK_HMAC_SECRET"
        ),
    )
    mcp_service_token: SecretStr = Field(
        default=SecretStr(""),
        validation_alias=AliasChoices("MCP_SERVICE_TOKEN", "AEGISOPS_MCP_SERVICE_SECRET"),
    )
    approval_token_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    webhook_replay_window_seconds: int = Field(default=300, ge=30, le=3600)

    # TrueForge & MCP Endpoints
    trueforge_base_url: str = Field(default="http://127.0.0.1:8790")
    trueforge_token: SecretStr | None = Field(default=None)
    observability_mcp_url: str = Field(default="http://127.0.0.1:8792/mcp")
    git_deploy_mcp_url: str = Field(default="http://127.0.0.1:8793/mcp")
    zep_server_url: str = Field(default="http://127.0.0.1:8794")
    aegisops_require_sandbox: bool = Field(default=True)
    sandbox_verifier_mode: Literal["auto", "docker", "isolated_subprocess"] = Field(
        default="auto"
    )
    sandbox_verifier_image: str = Field(default="aegisops-verifier:latest")
    sandbox_timeout_seconds: int = Field(default=60, ge=5, le=300)

    # Round-1 Model Policy Guard
    aegisops_primary_model: str = Field(default="google-gemini/gemini-2-5-flash")
    aegisops_allowed_model_prefixes: str = Field(
        default="google-gemini/,groq/,ollama/"
    )
    aegisops_allow_paid_models: bool = Field(default=False)

    # Runtime Directory (never inside source tree)
    aegisops_runtime_dir: Path = Field(default=_ROOT_DIR / ".aegisops" / "runtime")

    @field_validator("database_schema")
    @classmethod
    def validate_schema_name(cls, value: str) -> str:
        clean = value.strip()
        if not _SCHEMA_NAME_RE.match(clean):
            raise ValueError(
                "DATABASE_SCHEMA must be a valid lowercase PostgreSQL identifier (1-63 chars)."
            )
        if clean == "trueforge":
            raise ValueError(
                "DATABASE_SCHEMA must stay separate from TrueForge's internal 'trueforge' schema."
            )
        return clean

    @field_validator("database_url", "migration_database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        normalized = _normalize_asyncpg_url(value.get_secret_value())
        if not normalized.startswith("postgresql+asyncpg://"):
            raise ValueError(
                "DATABASE_URL must use postgresql+asyncpg://, postgresql://, or postgres://."
            )
        return SecretStr(normalized)

    @model_validator(mode="after")
    def validate_environment_security(self) -> "Settings":
        origins = self.allowed_origins_list
        if self.aegisops_env in ("staging", "production"):
            if "*" in origins:
                raise ValueError(
                    "Wildcard CORS origin '*' is forbidden in staging and production."
                )
            if self.aegisops_demo_mode:
                raise ValueError("AEGISOPS_DEMO_MODE must be false in staging/production.")
            if self.sandbox_verifier_mode == "isolated_subprocess":
                raise ValueError(
                    "SANDBOX_VERIFIER_MODE cannot bypass container isolation in staging/production."
                )
            if self.database_ssl_mode == "disable":
                raise ValueError(
                    "DATABASE_SSL_MODE cannot be 'disable' in staging or production."
                )
            for name, secret in (
                ("AEGISOPS_JWT_SECRET", self.aegisops_jwt_secret),
                ("AEGISOPS_APPROVAL_HMAC_SECRET", self.aegisops_approval_hmac_secret),
                ("AEGISOPS_WEBHOOK_SECRET", self.aegisops_webhook_secret),
                ("MCP_SERVICE_TOKEN", self.mcp_service_token),
            ):
                if len(secret.get_secret_value().strip()) < 32:
                    raise ValueError(
                        f"{name} must be configured with at least 32 characters in {self.aegisops_env}."
                    )

        if not self.aegisops_allow_paid_models and self.aegisops_primary_model.strip():
            prefixes = _parse_str_list(self.aegisops_allowed_model_prefixes)
            if prefixes and not any(
                self.aegisops_primary_model.strip().startswith(prefix)
                for prefix in prefixes
            ):
                raise ValueError(
                    f"Model '{self.aegisops_primary_model}' violates Round-1 free/OSS prefix allowlist {prefixes}."
                )
        return self

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.rstrip("/") for o in _parse_str_list(self.aegisops_allowed_origins)]

    @property
    def async_database_url(self) -> str:
        return _normalize_asyncpg_url(self.database_url.get_secret_value())

    @property
    def async_migration_database_url(self) -> str:
        if self.migration_database_url is not None:
            raw = self.migration_database_url.get_secret_value().strip()
            if raw:
                return _normalize_asyncpg_url(raw)
        return self.async_database_url

    @property
    def alembic_database_url(self) -> str:
        return _to_sync_alembic_url(self.async_migration_database_url)

    def resolved_jwt_secret(self) -> str:
        raw = self.aegisops_jwt_secret.get_secret_value().strip()
        if raw:
            return raw
        if self.aegisops_env in ("development", "test"):
            return f"{_SAFE_DEV_SECRET}-jwt"
        raise RuntimeError("AEGISOPS_JWT_SECRET is required")

    def resolved_approval_secret(self) -> str:
        raw = self.aegisops_approval_hmac_secret.get_secret_value().strip()
        if raw:
            return raw
        if self.aegisops_env in ("development", "test"):
            return f"{_SAFE_DEV_SECRET}-approval"
        raise RuntimeError("AEGISOPS_APPROVAL_HMAC_SECRET is required")

    def resolved_webhook_secret(self) -> str:
        raw = self.aegisops_webhook_secret.get_secret_value().strip()
        if raw:
            return raw
        if self.aegisops_env in ("development", "test"):
            return f"{_SAFE_DEV_SECRET}-webhook"
        raise RuntimeError("AEGISOPS_WEBHOOK_SECRET is required")

    def resolved_mcp_token(self) -> str:
        raw = self.mcp_service_token.get_secret_value().strip()
        if raw:
            return raw
        if self.aegisops_env in ("development", "test"):
            return f"{_SAFE_DEV_SECRET}-mcp"
        raise RuntimeError("MCP_SERVICE_TOKEN is required")

    def database_connect_args(self) -> dict[str, Any]:
        """Build asyncpg connect_args for SSL and Supavisor/PgBouncer safety."""
        args: dict[str, Any] = {}
        if self.database_ssl_mode == "disable":
            args["ssl"] = False
        elif self.database_ssl_mode == "prefer":
            args["ssl"] = "prefer"
        elif self.database_ssl_mode == "require":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            args["ssl"] = ctx
        elif self.database_ssl_mode in ("verify-ca", "verify-full"):
            ca = str(self.database_ssl_ca_path) if self.database_ssl_ca_path else None
            ctx = ssl.create_default_context(cafile=ca)
            ctx.check_hostname = self.database_ssl_mode == "verify-full"
            args["ssl"] = ctx

        if self.database_use_pgbouncer:
            args["statement_cache_size"] = 0
        # Every ORM table and Alembic target explicitly specifies schema="aegisops";
        # keeping Postgres default current_schema() avoids SQLAlchemy schema=None reflection mismatch.
        return args


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings singleton."""
    return Settings()
