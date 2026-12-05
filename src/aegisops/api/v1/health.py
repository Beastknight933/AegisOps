"""Liveness (/healthz) and database/runtime readiness (/readyz) endpoints."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Response, status
import httpx

from aegisops import __version__
from aegisops.api.deps import get_app_settings, get_db_manager
from aegisops.core.config import Settings
from aegisops.database.session import DatabaseManager, check_database_health
from aegisops.schemas.common import ComponentHealth, HealthResponse, ReadinessResponse

router = APIRouter(tags=["health"])


async def _probe_http_endpoint(url: str) -> ComponentHealth:
    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(url)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if resp.status_code < 400:
            return ComponentHealth(status="ok", latency_ms=elapsed_ms)
        return ComponentHealth(
            status="degraded", latency_ms=elapsed_ms, detail=f"HTTP {resp.status_code}"
        )
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return ComponentHealth(
            status="unreachable", latency_ms=elapsed_ms, detail=type(exc).__name__
        )


def _derive_healthz_url(mcp_url: str) -> str:
    return mcp_url.removesuffix("/mcp").rstrip("/") + "/healthz"


@router.get("/healthz", response_model=HealthResponse)
async def healthz(settings: Settings = Depends(get_app_settings)) -> HealthResponse:
    """Process liveness probe (does not hit external dependencies)."""
    return HealthResponse(
        status="ok",
        service="aegisops-api",
        version=__version__,
        environment=settings.aegisops_env,
    )


@router.get("/readyz", response_model=ReadinessResponse)
async def readyz(
    response: Response,
    settings: Settings = Depends(get_app_settings),
    db_manager: DatabaseManager = Depends(get_db_manager),
) -> ReadinessResponse:
    """Verify PostgreSQL connectivity, schema migration state, and runtime reachability."""
    db_ok, db_ms, db_err = await check_database_health(
        db_manager, expected_schema=settings.database_schema
    )
    if db_ok:
        db_health = ComponentHealth(status="ok", latency_ms=db_ms)
        schema_health = ComponentHealth(status="ok", latency_ms=db_ms)
    elif db_err and "not migrated" in db_err:
        db_health = ComponentHealth(status="ok", latency_ms=db_ms)
        schema_health = ComponentHealth(status="degraded", latency_ms=db_ms, detail=db_err)
    else:
        db_health = ComponentHealth(status="unreachable", latency_ms=db_ms, detail=db_err)
        schema_health = ComponentHealth(status="unreachable", detail="Database unavailable")

    tf_health = await _probe_http_endpoint(
        settings.trueforge_base_url.rstrip("/") + "/healthz"
    )
    obs_health = await _probe_http_endpoint(_derive_healthz_url(settings.observability_mcp_url))
    git_health = await _probe_http_endpoint(_derive_healthz_url(settings.git_deploy_mcp_url))

    # Core FastAPI backend readiness strictly requires database connectivity + schema.
    ready = db_health.status == "ok" and schema_health.status == "ok"
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        ready=ready,
        database=db_health,
        schema_ready=schema_health,
        trueforge=tf_health,
        observability_mcp=obs_health,
        git_deploy_mcp=git_health,
    )
