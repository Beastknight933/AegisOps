"""Route handlers for synthetic payment-service invoice tax API."""

from __future__ import annotations

import traceback
from typing import Any

from pydantic import ValidationError

from .models import InvoiceRequest
from .tax_calculator import calculate_invoice_tax


def handle_health() -> dict[str, Any]:
    """Return service liveness payload."""
    return {"service": "payment-service", "version": "1.4.0", "status": "UP"}


def handle_calculate_tax(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Process POST /api/v1/invoices/calculate-tax payload."""
    try:
        invoice_req = InvoiceRequest.model_validate(payload)
    except ValidationError as exc:
        return 422, {
            "ok": False,
            "error": "ValidationError",
            "details": exc.errors(include_url=False),
        }

    try:
        summary = calculate_invoice_tax(invoice_req)
        return 200, {"ok": True, "summary": summary.model_dump(mode="json")}
    except Exception as exc:
        return 500, {
            "ok": False,
            "error": type(exc).__name__,
            "message": str(exc),
            "traceback": traceback.format_exc(),
        }
