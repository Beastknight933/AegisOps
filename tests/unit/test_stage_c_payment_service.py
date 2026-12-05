"""Stage C tests: synthetic payment-service HTTP 500 ZeroDivisionError, metrics, and logs."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from payment_service.http_app import create_payment_app
from payment_service.invoice_api import handle_calculate_tax
from services.observability.log_generator import generate_rotated_logs


def test_tax_exempt_b2b_triggers_exact_zero_division_500() -> None:
    status, body = handle_calculate_tax(
        {
            "invoice_id": "INV-B2B-9001",
            "customer_id": "ent-9001",
            "customer_tier": "B2B",
            "region": "US-CA",
            "is_tax_exempt": True,
            "tax_exempt_cert_id": "CERT-99",
            "items": [
                {"sku": "ENT-LIC", "description": "Enterprise", "unit_price": 500.0, "quantity": 1}
            ],
        }
    )
    assert status == 500
    assert body["ok"] is False
    assert body["error"] == "ZeroDivisionError"
    assert "tax_calculator.py" in body["traceback"]


def test_malformed_invoice_payload_returns_422_not_500() -> None:
    status, body = handle_calculate_tax({"invoice_id": "", "customer_id": "c1", "items": []})
    assert status == 422
    assert body["ok"] is False
    assert body["error"] == "ValidationError"


@pytest.mark.asyncio
async def test_payment_http_app_breaches_10pct_slo_on_b2b_traffic() -> None:
    app = create_payment_app()
    b2c_payload = {
        "invoice_id": "INV-B2C-1",
        "customer_id": "cust-1",
        "customer_tier": "B2C",
        "region": "US-CA",
        "items": [{"sku": "PRO", "description": "Pro", "unit_price": 100.0, "quantity": 1}],
    }
    b2b_exempt_payload = {
        "invoice_id": "INV-B2B-1",
        "customer_id": "cust-2",
        "customer_tier": "B2B",
        "region": "US-CA",
        "is_tax_exempt": True,
        "items": [{"sku": "ENT", "description": "Ent", "unit_price": 500.0, "quantity": 1}],
    }

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        for _ in range(8):
            r = await client.post("/api/v1/invoices/calculate-tax", json=b2c_payload)
            assert r.status_code == 200
        for _ in range(2):
            r = await client.post("/api/v1/invoices/calculate-tax", json=b2b_exempt_payload)
            assert r.status_code == 500
            assert r.json()["error"] == "ZeroDivisionError"
            assert "traceback" not in r.json()

        r_metrics = await client.get("/metrics")
        assert r_metrics.status_code == 200
        snap = r_metrics.json()
        assert snap["total_requests"] == 10
        assert snap["error_500_count"] == 2
        assert snap["http_500_error_rate_pct"] == 20.0
        assert snap["slo_breached"] is True

        r_health = await client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "UP"
        assert r_health.json()["degraded"] is True


def test_log_generator_frames_match_payment_service_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "rotated.log"
    meta = generate_rotated_logs(log_path, line_count=6800, seed=42)
    assert meta["lines"] == 6800
    assert int(meta["byte_size"]) >= 400_000
    text = log_path.read_text(encoding="utf-8")
    assert 'File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax' in text
    assert 'File "src/payment_service/invoice_api.py", line 29, in handle_calculate_tax' in text
