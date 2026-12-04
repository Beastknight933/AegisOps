"""Simulated HTTP route handlers for payment-service."""

from typing import Any
from .models import InvoiceRequest
from .tax_calculator import calculate_invoice_tax


def handle_health() -> dict[str, Any]:
    """Return basic service liveness payload."""
    return {"service": "payment-service", "version": "1.4.0", "status": "UP"}


def handle_calculate_tax(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Process POST /api/v1/invoices/calculate-tax request payload."""
    try:
        invoice_req = InvoiceRequest.model_validate(payload)
        summary = calculate_invoice_tax(invoice_req)
        return 200, {"ok": True, "summary": summary.model_dump(mode="json")}
    except Exception as exc:
        return 500, {
            "ok": False,
            "error": type(exc).__name__,
            "message": str(exc),
        }
