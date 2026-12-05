"""FastAPI application factory, lifespan management, middleware, and error handling."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging
import re
import time
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from aegisops import __version__
from aegisops.api.v1.approvals import router as approvals_router
from aegisops.api.v1.health import router as health_router
from aegisops.api.v1.incidents import router as incidents_router
from aegisops.api.v1.memory import router as memory_router
from aegisops.api.v1.reports import router as reports_router
from aegisops.api.v1.runs import router as runs_router
from aegisops.core.config import Settings, get_settings
from aegisops.core.exceptions import AegisOpsError
from aegisops.core.logging import configure_logging, trace_id_var
from aegisops.database.session import DatabaseManager
from aegisops.schemas.common import ApiErrorResponse

logger = logging.getLogger(__name__)
_SAFE_TRACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class TraceContextMiddleware(BaseHTTPMiddleware):
    """Attach trace_id to every request/response and log structured request timing."""

    async def dispatch(self, request: Request, call_next):
        incoming = request.headers.get("X-Request-ID", "").strip()
        trace_id = incoming if _SAFE_TRACE_RE.match(incoming) else f"req_{uuid4().hex[:16]}"
        token = trace_id_var.set(trace_id)
        start = time.perf_counter()
        try:
            response = await call_next(request)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            response.headers["X-Request-ID"] = trace_id
            logger.info(
                "%s %s -> %s",
                request.method,
                request.url.path,
                response.status_code,
                extra={
                    "event": "http_request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": elapsed_ms,
                },
            )
            return response
        finally:
            trace_id_var.reset(token)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Instantiate configured FastAPI backend application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        db_manager = DatabaseManager(cfg)
        app.state.db_manager = db_manager
        logger.info("AegisOps API initialized (env=%s, schema=%s)", cfg.aegisops_env, cfg.database_schema)
        try:
            yield
        finally:
            await db_manager.close()
            logger.info("AegisOps API shut down cleanly")

    app = FastAPI(
        title="AegisOps Autonomous SRE Backend",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/v1/docs" if cfg.aegisops_env != "production" else None,
        openapi_url="/api/v1/openapi.json" if cfg.aegisops_env != "production" else None,
    )
    app.state.settings = cfg

    app.add_middleware(TraceContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-AegisOps-Signature"],
    )

    @app.exception_handler(AegisOpsError)
    async def domain_error_handler(_request: Request, exc: AegisOpsError) -> JSONResponse:
        payload = ApiErrorResponse(
            code=exc.code,
            message=exc.message,
            details=exc.details,
            trace_id=trace_id_var.get(),
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        payload = ApiErrorResponse(
            code="VALIDATION_ERROR",
            message="Request payload failed Pydantic validation.",
            details={"errors": jsonable_encoder(exc.errors())},
            trace_id=trace_id_var.get(),
        )
        return JSONResponse(status_code=422, content=payload.model_dump())

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception: %s", type(exc).__name__)
        payload = ApiErrorResponse(
            code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            details={},
            trace_id=trace_id_var.get(),
        )
        return JSONResponse(status_code=500, content=payload.model_dump())

    app.include_router(health_router)
    app.include_router(incidents_router)
    app.include_router(memory_router)
    app.include_router(reports_router)
    app.include_router(approvals_router)
    app.include_router(runs_router)
    return app
