"""Existing regression tests for payment-service (v1.4.0)."""

import pytest
from payment_service import (
    CustomerTier,
    InvoiceLineItem,
    InvoiceRequest,
    calculate_invoice_tax,
    handle_calculate_tax,
    handle_health,
)


def test_standard_b2c_ca_invoice() -> None:
    req = InvoiceRequest(
        invoice_id="INV-1001",
        customer_id="cust-101",
        customer_tier=CustomerTier.B2C,
        region="US-CA",
        items=[
            InvoiceLineItem(
                sku="PRO-PLAN", description="Pro Subscription", unit_price=100.0, quantity=2
            )
        ],
    )
    res = calculate_invoice_tax(req)
    assert res.gross_subtotal == 200.0
    assert res.taxable_subtotal == 200.0
    assert res.tax_amount == 16.5
    assert res.total_due == 216.5


def test_b2b_non_exempt_invoice_with_discount() -> None:
    req = InvoiceRequest(
        invoice_id="INV-1002",
        customer_id="cust-202",
        customer_tier=CustomerTier.B2B,
        region="US-NY",
        discount_pct=10.0,
        is_tax_exempt=False,
        items=[
            InvoiceLineItem(sku="API-PACK", description="API Quota", unit_price=500.0, quantity=1)
        ],
    )
    res = calculate_invoice_tax(req)
    assert res.gross_subtotal == 500.0
    assert res.discount_amount == 50.0
    assert res.taxable_subtotal == 450.0
    assert res.tax_amount == 39.94
    assert res.total_due == 489.94


def test_mixed_taxable_and_nontaxable_line_items() -> None:
    req = InvoiceRequest(
        invoice_id="INV-1003",
        customer_id="cust-303",
        region="EU-DE",
        items=[
            InvoiceLineItem(sku="HW-01", description="Hardware Token", unit_price=100.0, quantity=1, taxable=True),
            InvoiceLineItem(sku="DEP-01", description="Refundable Deposit", unit_price=50.0, quantity=1, taxable=False),
        ],
    )
    res = calculate_invoice_tax(req)
    assert res.gross_subtotal == 150.0
    assert res.taxable_subtotal == 100.0
    assert res.tax_amount == 19.0
    assert res.total_due == 169.0


def test_invalid_zero_quantity_rejected() -> None:
    with pytest.raises(Exception):
        InvoiceLineItem(sku="BAD-01", description="Invalid Qty", unit_price=10.0, quantity=0)


def test_invoice_api_happy_path_returns_200() -> None:
    status, body = handle_calculate_tax(
        {
            "invoice_id": "INV-1004",
            "customer_id": "cust-404",
            "customer_tier": "B2C",
            "region": "IN-KA",
            "items": [
                {"sku": "CLOUD-10", "description": "Cloud Compute", "unit_price": 100.0, "quantity": 1}
            ],
        }
    )
    assert status == 200
    assert body["ok"] is True
    assert body["summary"]["total_due"] == 118.0


def test_health_endpoint() -> None:
    payload = handle_health()
    assert payload["service"] == "payment-service"
    assert payload["status"] == "UP"
