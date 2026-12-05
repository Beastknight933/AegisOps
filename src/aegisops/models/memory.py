"""Cross-run incident memory and stack trace fingerprint SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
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
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from aegisops.database.base import Base
from aegisops.models.enums import ResolutionOutcome


class StackTraceFingerprint(Base):
    __tablename__ = "stack_trace_fingerprints"
    __table_args__ = (
        CheckConstraint("line_number >= 0", name="fingerprint_line_nonneg"),
        CheckConstraint("occurrence_count >= 1", name="fingerprint_occ_pos"),
        Index(
            "ix_fingerprints_service_exc",
            "service_name",
            "exception_type",
            text("last_seen_at DESC"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False)
    exception_type: Mapped[str] = mapped_column(String(128), nullable=False)
    module_path: Mapped[str] = mapped_column(String(256), nullable=False)
    function_name: Mapped[str] = mapped_column(String(128), nullable=False)
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    normalized_trace: Mapped[str] = mapped_column(Text, nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class IncidentMemory(Base):
    __tablename__ = "incident_memory"
    __table_args__ = (
        UniqueConstraint(
            "fingerprint_id",
            "source_incident_id",
            name="uq_memory_fingerprint_incident",
        ),
        CheckConstraint(
            "confidence_score >= 0.0 AND confidence_score <= 1.0",
            name="memory_confidence_range",
        ),
        CheckConstraint(
            f"resolution_outcome IN ({', '.join(repr(v.value) for v in ResolutionOutcome)})",
            name="memory_resolution_outcome",
        ),
        Index(
            "ix_incident_memory_service_created",
            "service_name",
            text("created_at DESC"),
        ),
        Index("ix_incident_memory_tags_gin", "tags", postgresql_using="gin"),
        Index(
            "ix_incident_memory_fts",
            text(
                "to_tsvector('english'::regconfig, (COALESCE(root_cause_summary, ''::text) || ' '::text) || COALESCE(verified_fix_summary, ''::text))"
            ),
            postgresql_using="gin",
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    fingerprint_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.stack_trace_fingerprints.id", ondelete="RESTRICT"),
        nullable=False,
    )
    source_incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.incidents.id", ondelete="CASCADE"),
        nullable=False,
    )
    service_name: Mapped[str] = mapped_column(String(128), nullable=False)
    root_cause_summary: Mapped[str] = mapped_column(Text, nullable=False)
    verified_fix_summary: Mapped[str] = mapped_column(Text, nullable=False)
    resolution_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
