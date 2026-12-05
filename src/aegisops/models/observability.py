"""Service health checks, SRE incident reports, and immutable audit log models."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from aegisops.database.base import Base
from aegisops.models.enums import HealthStatus


class ServiceHealthCheck(Base):
    __tablename__ = "service_health_checks"
    __table_args__ = (
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in HealthStatus)})",
            name="health_status",
        ),
        CheckConstraint(
            "error_rate_pct >= 0.0 AND error_rate_pct <= 100.0",
            name="health_error_rate_range",
        ),
        Index(
            "ix_health_checks_service_checked",
            "service_name",
            text("checked_at DESC"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.incidents.id", ondelete="SET NULL"),
        nullable=True,
    )
    service_name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    error_rate_pct: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    head_commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    probes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IncidentReport(Base):
    __tablename__ = "incident_reports"
    __table_args__ = (
        CheckConstraint(
            "estimated_read_seconds >= 1 AND estimated_read_seconds <= 120",
            name="report_read_time",
        ),
        Index("ix_incident_reports_incident_gen", "incident_id", text("generated_at DESC")),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.incidents.id", ondelete="CASCADE"),
        nullable=False,
    )
    run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.agent_runs.id", ondelete="SET NULL"),
        nullable=True,
        unique=True,
    )
    brief_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    structured_brief: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    markdown_body: Mapped[str] = mapped_column(Text, nullable=False)
    estimated_read_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index(
            "ix_audit_logs_resource",
            "resource_type",
            "resource_id",
            text("created_at DESC"),
        ),
        Index("ix_audit_logs_actor", "actor_id", text("created_at DESC")),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    request_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
