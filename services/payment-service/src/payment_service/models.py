"""Domain models for invoice tax calculation."""

from enum import Enum
from pydantic import BaseModel, Field, field_validator


class CustomerTier(str, Enum):
    B2C = "B2C"
    B2B = "B2B"
    ENTERPRISE = "ENTERPRISE"


class InvoiceLineItem(BaseModel):
    sku: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    unit_price: float = Field(..., ge=0.0)
    quantity: int = Field(..., gt=0)
    taxable: bool = True

    @field_validator("sku")
    @classmethod
    def normalize_sku(cls, value: str) -> str:
        return value.strip().upper()


class InvoiceRequest(BaseModel):
    invoice_id: str = Field(..., min_length=1)
    customer_id: str = Field(..., min_length=1)
    customer_tier: CustomerTier = CustomerTier.B2C
    currency: str = Field(default="USD", min_length=3, max_length=3)
    region: str = Field(default="US-CA", min_length=2)
    is_tax_exempt: bool = False
    tax_exempt_cert_id: str | None = None
    discount_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    items: list[InvoiceLineItem] = Field(..., min_length=1)


class InvoiceTaxSummary(BaseModel):
    invoice_id: str
    currency: str
    customer_tier: CustomerTier
    gross_subtotal: float
    discount_amount: float
    taxable_subtotal: float
    tax_rate: float
    tax_amount: float
    effective_tax_share: float
    total_due: float
    is_tax_exempt: bool
