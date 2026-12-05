"""Shared Pydantic v2 response, error, health, and pagination contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class ApiErrorResponse(BaseModel):
    """Sanitized API error envelope returned on all 4xx/5xx responses."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
    trace_id: str


class HealthResponse(BaseModel):
    """Lightweight liveness check payload."""

    model_config = ConfigDict(extra="forbid")

    status: str = "ok"
    service: str = "aegisops-api"
    version: str
    environment: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ComponentHealth(BaseModel):
    """Status of a backing dependency checked by /readyz."""

    model_config = ConfigDict(extra="forbid")

    status: str  # ok | degraded | unreachable | not_configured
    latency_ms: float | None = None
    detail: str | None = None


class ReadinessResponse(BaseModel):
    """Aggregated readiness report for PostgreSQL, schema migration, and runtimes."""

    model_config = ConfigDict(extra="forbid")

    ready: bool
    database: ComponentHealth
    schema_ready: ComponentHealth
    trueforge: ComponentHealth
    observability_mcp: ComponentHealth
    git_deploy_mcp: ComponentHealth


class PaginatedResponse(BaseModel, Generic[T]):
    """Consistent keyset/offset collection wrapper."""

    model_config = ConfigDict(extra="forbid")

    items: list[T]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
