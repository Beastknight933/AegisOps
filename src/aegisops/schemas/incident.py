"""Pydantic v2 contracts for Stage B incident ingestion, lifecycle, and event timeline."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegisops.models.enums import ActorType, IncidentStatus, Severity

_SERVICE_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}[a-z0-9]$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _validate_service_slug(value: str) -> str:
    clean = value.strip()
    if not _SERVICE_SLUG_RE.match(clean):
        raise ValueError(
            "service_name must match lowercase slug pattern ^[a-z][a-z0-9-]{1,62}[a-z0-9]$"
        )
    return clean


class AlertIngestRequest(BaseModel):
    """Inbound observability alert webhook or operator alert trigger."""

    model_config = ConfigDict(extra="forbid")

    external_alert_id: str = Field(..., min_length=1, max_length=128)
    service_name: str = Field(..., min_length=3, max_length=64)
    metric: str = Field(default="http_500_error_rate_pct", min_length=1, max_length=128)
    current_value: float = Field(..., ge=0.0, le=1000000.0)
    threshold: float = Field(default=10.0, ge=0.0, le=1000000.0)
    impacted_endpoint: str = Field(
        default="/api/v1/invoices/calculate-tax", min_length=1, max_length=256
    )
    correlation_id: str | None = Field(default=None, max_length=128)
    severity: Severity | None = None
    title: str | None = Field(default=None, max_length=256)
    summary: str = Field(default="", max_length=2000)
    payload: dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime | None = None
    force_new: bool = False

    @field_validator("service_name")
    @classmethod
    def check_service_name(cls, v: str) -> str:
        return _validate_service_slug(v)

    @field_validator("external_alert_id")
    @classmethod
    def check_external_id(cls, v: str) -> str:
        clean = v.strip()
        if not _SAFE_ID_RE.match(clean):
            raise ValueError("external_alert_id contains disallowed characters.")
        return clean

    @field_validator("correlation_id")
    @classmethod
    def check_correlation_id(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            return None
        if not _SAFE_ID_RE.match(clean):
            raise ValueError("correlation_id contains disallowed characters.")
        return clean


class IncidentCreateRequest(BaseModel):
    """Manual operator creation of an incident."""

    model_config = ConfigDict(extra="forbid")

    external_alert_id: str | None = Field(default=None, max_length=128)
    service_name: str = Field(..., min_length=3, max_length=64)
    severity: Severity = Severity.HIGH
    title: str = Field(..., min_length=3, max_length=256)
    correlation_id: str | None = Field(default=None, max_length=128)
    impacted_endpoint: str = Field(default="/", min_length=1, max_length=256)
    error_rate_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("service_name")
    @classmethod
    def check_service_name(cls, v: str) -> str:
        return _validate_service_slug(v)


class IncidentStatusUpdateRequest(BaseModel):
    """Validated lifecycle transition request."""

    model_config = ConfigDict(extra="forbid")

    status: IncidentStatus
    reason: str = Field(..., min_length=3, max_length=1000)
    suspect_commit_id: UUID | None = None
    fingerprint_id: UUID | None = None


class IncidentEventResponse(BaseModel):
    """Immutable incident timeline event."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: UUID
    incident_id: UUID
    correlation_id: str
    event_type: str
    actor_type: ActorType
    actor_id: str
    payload: dict[str, Any]
    occurred_at: datetime


class IncidentResponse(BaseModel):
    """Canonical persisted incident representation."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    id: UUID
    external_alert_id: str
    correlation_id: str
    service_name: str
    severity: Severity
    status: IncidentStatus
    title: str
    fingerprint_id: UUID | None
    suspect_commit_id: UUID | None
    alert_payload: dict[str, Any]
    detected_at: datetime
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class AlertIngestResponse(BaseModel):
    """Result returned by alert ingestion indicating creation vs deduplication."""

    model_config = ConfigDict(extra="forbid")

    created: bool
    duplicate_suppressed: bool
    primary_slo_breached: bool
    incident: IncidentResponse
    event_id: UUID
    duplicate_reason: str | None = None


class IncidentDetailResponse(BaseModel):
    """Incident detail including recent timeline events."""

    model_config = ConfigDict(extra="forbid")

    incident: IncidentResponse
    events: list[IncidentEventResponse]
