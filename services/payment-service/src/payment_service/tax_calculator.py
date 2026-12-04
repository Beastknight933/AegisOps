"""Invoice tax calculation engine for payment-service."""

from .models import CustomerTier, InvoiceRequest, InvoiceTaxSummary

REGION_TAX_RATES: dict[str, float] = {
    "US-CA": 0.0825,
    "US-NY": 0.08875,
    "US-TX": 0.0625,
    "US-OR": 0.0,
    "EU-DE": 0.19,
    "IN-KA": 0.18,
}


def get_region_tax_rate(region: str) -> float:
    """Return configured regional tax rate, defaulting to 0.07 for unknown regions."""
    return REGION_TAX_RATES.get(region.upper(), 0.07)


def calculate_invoice_tax(request: InvoiceRequest) -> InvoiceTaxSummary:
    """Compute subtotal, discounts, regional tax, and effective tax share for an invoice."""
    gross_subtotal = round(
        sum(item.unit_price * item.quantity for item in request.items),
        2,
    )
    discount_amount = round(gross_subtotal * (request.discount_pct / 100.0), 2)
    net_subtotal = max(0.0, round(gross_subtotal - discount_amount, 2))

    if request.is_tax_exempt and request.customer_tier in (
        CustomerTier.B2B,
        CustomerTier.ENTERPRISE,
    ):
        taxable_subtotal = 0.0
        tax_rate = 0.0
    else:
        raw_taxable = sum(
            item.unit_price * item.quantity for item in request.items if item.taxable
        )
        # Apply proportional discount to taxable items
        discount_factor = 1.0 - (request.discount_pct / 100.0)
        taxable_subtotal = round(raw_taxable * discount_factor, 2)
        tax_rate = get_region_tax_rate(request.region)

    tax_amount = round(taxable_subtotal * tax_rate, 2)

    # BUG (introduced in commit 4): unguarded division when taxable_subtotal == 0.0
    # on tax-exempt B2B/Enterprise invoices (or zero-tax regions/exempt items).
    effective_tax_share = round(tax_amount / taxable_subtotal, 4)

    total_due = round(net_subtotal + tax_amount, 2)

    return InvoiceTaxSummary(
        invoice_id=request.invoice_id,
        currency=request.currency.upper(),
        customer_tier=request.customer_tier,
        gross_subtotal=gross_subtotal,
        discount_amount=discount_amount,
        taxable_subtotal=taxable_subtotal,
        tax_rate=tax_rate,
        tax_amount=tax_amount,
        effective_tax_share=effective_tax_share,
        total_due=total_due,
        is_tax_exempt=request.is_tax_exempt,
    )
