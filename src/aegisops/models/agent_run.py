"""Agent run and execution step SQLAlchemy models."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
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
from aegisops.models.enums import RunStatus, StepStatus, StepType, TelemetryStatus


class AgentRun(Base):
    __tablename__ = "agent_runs"
    __table_args__ = (
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in RunStatus)})",
            name="agent_runs_status",
        ),
        CheckConstraint(
            f"telemetry_status IN ({', '.join(repr(v.value) for v in TelemetryStatus)})",
            name="agent_runs_telemetry_status",
        ),
        CheckConstraint("attempt_count >= 0 AND attempt_count <= 10", name="agent_runs_attempts"),
        Index("ix_agent_runs_incident_created", "incident_id", text("created_at DESC")),
        Index(
            "uq_agent_runs_tf_session_turn",
            "trueforge_session_id",
            "trueforge_turn_id",
            unique=True,
            postgresql_where=text(
                "trueforge_session_id IS NOT NULL AND trueforge_turn_id IS NOT NULL"
            ),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.incidents.id", ondelete="CASCADE"),
        nullable=False,
    )
    trueforge_session_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trueforge_turn_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=RunStatus.QUEUED.value
    )
    telemetry_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=TelemetryStatus.LIVE.value
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    memory_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    runtime_config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class AgentStep(Base):
    __tablename__ = "agent_steps"
    __table_args__ = (
        UniqueConstraint("run_id", "step_seq", name="uq_agent_steps_run_seq"),
        CheckConstraint(
            f"step_type IN ({', '.join(repr(v.value) for v in StepType)})",
            name="agent_steps_type",
        ),
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in StepStatus)})",
            name="agent_steps_status",
        ),
        Index("ix_agent_steps_run_seq", "run_id", "step_seq"),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.agent_runs.id", ondelete="CASCADE"),
        nullable=False,
    )
    step_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    thread_id: Mapped[str] = mapped_column(String(128), nullable=False, default="main")
    step_type: Mapped[str] = mapped_column(String(32), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    input_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    output_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
