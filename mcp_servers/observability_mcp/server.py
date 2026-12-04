"""Observability & Service Health MCP Server (Streamable HTTP on port 8792)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp_servers.common import (  # noqa: E402
    LOG_PATH,
    REPO_DIR,
    ensure_runtime_initialized,
    probe_payment_service,
    read_state,
    run_git,
    update_state,
    validate_service_name,
)

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

mcp = MCPServer(
    name="observability-mcp",
    instructions=(
        "Observability MCP server for AegisOps: active alerts, live metrics "
        "(with simulated 503 failover testing), rotated log archives (6,800 lines), "
        "and real-time payment-service health probes."
    ),
)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def list_active_alerts(service: str = "payment-service") -> str:
    """List currently firing SRE alerts for the target microservice."""
    clean = validate_service_name(service)
    health = probe_payment_service(REPO_DIR)
    state = read_state()
    if health["status"] == "HEALTHY":
        return json.dumps(
            {
                "service": clean,
                "active_alerts": [],
                "message": "No active high-severity alerts; service probes are HEALTHY.",
            },
            indent=2,
        )
    return json.dumps(
        {
            "service": clean,
            "active_alerts": [state["active_alert"]],
        },
        indent=2,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def query_live_metrics(service: str = "payment-service", window_minutes: int = 15) -> str:
    """Query live Prometheus/VictoriaMetrics telemetry for HTTP 500 error rates and latency.

    Raises an HTTP 503 Upstream Timeout error when the metrics backend is degraded
    so the agent must fail over to rotated log archives.
    """
    clean = validate_service_name(service)
    state = read_state()
    if state.get("metrics_503_fault", True):
        raise RuntimeError(
            "HTTP 503 Upstream Timeout: Prometheus query frontend (metrics.internal:9090) "
            f"timed out querying {clean} over {window_minutes}m window. "
            "Fail over to get_log_archive_info and get_rotated_log_archive."
        )
    health = probe_payment_service(REPO_DIR)
    return json.dumps(
        {
            "service": clean,
            "window_minutes": window_minutes,
            "status": health["status"],
            "http_500_rate_pct": health["http_500_error_rate_pct"],
            "p99_latency_ms": 412.0 if health["status"] != "HEALTHY" else 28.4,
            "source": "live-metrics",
        },
        indent=2,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_log_archive_info(service: str = "payment-service", incident_id: str | None = None) -> str:
    """List available rotated log archives when live metrics time out."""
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    raw = LOG_PATH.read_text(encoding="utf-8")
    line_count = len(raw.splitlines())
    byte_size = len(raw.encode("utf-8"))
    return json.dumps(
        {
            "service": clean,
            "incident_id": incident_id or "ALT-PAY-500-0302",
            "archives": [
                {
                    "archive_id": "latest",
                    "filename": LOG_PATH.name,
                    "line_count": line_count,
                    "byte_size": byte_size,
                    "note": (
                        "Archive is ~450KB+ (~100k tokens). Call get_rotated_log_archive; "
                        "TrueForge will offload large output to sandbox for Python aggregation."
                    ),
                }
            ],
        },
        indent=2,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_rotated_log_archive(service: str = "payment-service", archive_id: str = "latest") -> str:
    """Fetch the full rotated log archive (6,800 lines) for sandboxed forensic analysis."""
    validate_service_name(service)
    if archive_id not in ("latest", LOG_PATH.name):
        raise ValueError(f"Unknown archive_id {archive_id!r}; expected 'latest'")
    ensure_runtime_initialized()
    return LOG_PATH.read_text(encoding="utf-8")


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_service_health(service: str = "payment-service") -> str:
    """Run live synthetic B2C and B2B tax-exempt invoice probes against payment-service."""
    clean = validate_service_name(service)
    health = probe_payment_service(REPO_DIR)
    head_proc = run_git(REPO_DIR, "rev-parse", "--short", "HEAD")
    state = read_state()
    return json.dumps(
        {
            **health,
            "service": clean,
            "current_commit": head_proc.stdout.strip(),
            "metrics_503_fault": state.get("metrics_503_fault", True),
            "deployments_count": len(state.get("deployments", [])),
        },
        indent=2,
    )


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "server": "observability-mcp"})


@mcp.custom_route("/api/state", methods=["GET"])
async def api_state(_request: Request) -> JSONResponse:
    state = read_state()
    health = probe_payment_service(REPO_DIR)
    head = run_git(REPO_DIR, "rev-parse", "--short", "HEAD").stdout.strip()
    return JSONResponse(
        {
            "state": state,
            "health": health,
            "current_commit": head,
            "log_bytes": LOG_PATH.stat().st_size if LOG_PATH.exists() else 0,
        }
    )


@mcp.custom_route("/api/fault", methods=["POST"])
async def api_fault(request: Request) -> JSONResponse:
    body: dict[str, Any] = await request.json()
    if "metrics_503_fault" not in body or not isinstance(body["metrics_503_fault"], bool):
        return JSONResponse({"error": "metrics_503_fault boolean required"}, status_code=400)
    updated = update_state({"metrics_503_fault": body["metrics_503_fault"]})
    return JSONResponse({"ok": True, "metrics_503_fault": updated["metrics_503_fault"]})


def create_app():
    ensure_runtime_initialized()
    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app


if __name__ == "__main__":
    port = int(os.environ.get("OBSERVABILITY_MCP_PORT", "8792"))
    host = os.environ.get("AEGISOPS_HOST", "127.0.0.1")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")
