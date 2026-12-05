"""Runnable FastAPI ASGI application for synthetic payment-service."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import threading
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import uvicorn

from .invoice_api import handle_calculate_tax, handle_health

logger = logging.getLogger("payment_service.http")


@dataclass
class TrafficMetrics:
    total_requests: int = 0
    error_500_count: int = 0
    b2c_ok_count: int = 0
    b2b_error_count: int = 0
    recent_logs: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, status_code: int, customer_tier: str, log_line: str) -> None:
        with self._lock:
            self.total_requests += 1
            if status_code == 500:
                self.error_500_count += 1
                if customer_tier == "B2B":
                    self.b2b_error_count += 1
            elif status_code == 200 and customer_tier == "B2C":
                self.b2c_ok_count += 1
            self.recent_logs.append(log_line)
            if len(self.recent_logs) > 200:
                self.recent_logs = self.recent_logs[-200:]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            rate = (
                round((self.error_500_count / self.total_requests) * 100.0, 2)
                if self.total_requests > 0
                else 0.0
            )
            return {
                "service": "payment-service",
                "total_requests": self.total_requests,
                "error_500_count": self.error_500_count,
                "http_500_error_rate_pct": rate,
                "b2c_ok_count": self.b2c_ok_count,
                "b2b_error_count": self.b2b_error_count,
                "slo_threshold_pct": 10.0,
                "slo_breached": rate > 10.0,
            }


def create_payment_app() -> FastAPI:
    """Create FastAPI instance wrapping synthetic payment-service routes and metrics."""
    app = FastAPI(title="AegisOps Synthetic payment-service", version="1.4.0")
    metrics = TrafficMetrics()
    app.state.metrics = metrics

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        payload = handle_health()
        snap = metrics.snapshot()
        payload["http_500_error_rate_pct"] = snap["http_500_error_rate_pct"]
        payload["degraded"] = snap["slo_breached"]
        return payload

    @app.get("/metrics")
    async def get_metrics() -> dict[str, Any]:
        return metrics.snapshot()

    @app.post("/api/v1/invoices/calculate-tax")
    async def calculate_tax_endpoint(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"ok": False, "error": "InvalidJSON", "message": "Malformed JSON body"},
            )
        if not isinstance(body, dict):
            return JSONResponse(
                status_code=422,
                content={"ok": False, "error": "ValidationError", "message": "JSON object expected"},
            )

        tier = str(body.get("customer_tier", "B2C"))
        inv_id = str(body.get("invoice_id", "unknown"))
        status_code, resp = handle_calculate_tax(body)
        if status_code == 500:
            err = resp.get("error", "InternalError")
            log_line = (
                f"ERROR POST /api/v1/invoices/calculate-tax 500 tier={tier} "
                f"tax_exempt={body.get('is_tax_exempt')} inv={inv_id} err={err}"
            )
            logger.error(log_line)
        else:
            log_line = f"INFO  POST /api/v1/invoices/calculate-tax {status_code} tier={tier} inv={inv_id}"
            logger.info(log_line)

        metrics.record(status_code, tier, log_line)
        # Do not leak raw server traceback over external HTTP; log internally.
        public_resp = {k: v for k, v in resp.items() if k != "traceback"}
        return JSONResponse(status_code=status_code, content=public_resp)

    return app


if __name__ == "__main__":
    uvicorn.run(create_payment_app(), host="127.0.0.1", port=8795, log_level="info")
