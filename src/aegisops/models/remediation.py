"""Git commits, patch candidates, verifications, approvals, and remediation models."""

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
from aegisops.models.enums import (
    ApprovalDecisionType,
    ApprovalStatus,
    ExecutionStatus,
    PatchStatus,
    RemediationAction,
)


class GitCommit(Base):
    __tablename__ = "git_commits"
    __table_args__ = (
        UniqueConstraint("service_name", "commit_sha", name="uq_git_commits_service_sha"),
        Index(
            "ix_git_commits_service_committed",
            "service_name",
            text("committed_at DESC"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    service_name: Mapped[str] = mapped_column(String(128), nullable=False)
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    short_sha: Mapped[str] = mapped_column(String(16), nullable=False)
    author_name: Mapped[str] = mapped_column(String(128), nullable=False)
    author_email: Mapped[str] = mapped_column(String(256), nullable=False)
    commit_message: Mapped[str] = mapped_column(Text, nullable=False)
    is_baseline_good: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    changed_files: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    committed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PatchCandidate(Base):
    __tablename__ = "patch_candidates"
    __table_args__ = (
        CheckConstraint(
            "char_length(patch_sha256) = 64", name="patch_candidates_sha256_len"
        ),
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in PatchStatus)})",
            name="patch_candidates_status",
        ),
        Index(
            "ix_patch_candidates_incident_created",
            "incident_id",
            text("created_at DESC"),
        ),
        Index("ix_patch_candidates_sha256", "patch_sha256"),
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
    )
    base_commit_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.git_commits.id", ondelete="SET NULL"),
        nullable=True,
    )
    patch_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    unified_diff: Mapped[str] = mapped_column(Text, nullable=False)
    repro_test_code: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=PatchStatus.DRAFT.value
    )
    changed_files: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    blast_radius: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class PatchVerification(Base):
    __tablename__ = "patch_verifications"
    __table_args__ = (
        CheckConstraint(
            "total_tests >= 0 AND passed_tests >= 0 AND failed_tests >= 0",
            name="patch_verif_counts",
        ),
        Index(
            "ix_patch_verif_candidate_verified",
            "patch_candidate_id",
            text("verified_at DESC"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    patch_candidate_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.patch_candidates.id", ondelete="CASCADE"),
        nullable=False,
    )
    verifier_type: Mapped[str] = mapped_column(String(64), nullable=False)
    container_image_digest: Mapped[str] = mapped_column(String(128), nullable=False)
    baseline_passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    repro_failed_pre_fix: Mapped[bool] = mapped_column(Boolean, nullable=False)
    full_suite_passed_post_fix: Mapped[bool] = mapped_column(Boolean, nullable=False)
    total_tests: Mapped[int] = mapped_column(Integer, nullable=False)
    passed_tests: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_tests: Mapped[int] = mapped_column(Integer, nullable=False)
    stdout_excerpt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in ApprovalStatus)})",
            name="approval_requests_status",
        ),
        CheckConstraint(
            f"requested_action IN ({', '.join(repr(v.value) for v in RemediationAction)})",
            name="approval_requests_action",
        ),
        Index(
            "uq_approval_requests_pending_incident",
            "incident_id",
            unique=True,
            postgresql_where=text("status = 'PENDING'"),
        ),
        Index("ix_approval_requests_status_expires", "status", "expires_at"),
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
    )
    patch_candidate_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.patch_candidates.id", ondelete="SET NULL"),
        nullable=True,
    )
    requested_action: Mapped[str] = mapped_column(String(32), nullable=False)
    trueforge_thread_id: Mapped[str] = mapped_column(String(128), nullable=False)
    trueforge_tool_call_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ApprovalStatus.PENDING.value
    )
    target_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expected_patch_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    presentation_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class ApprovalDecision(Base):
    __tablename__ = "approval_decisions"
    __table_args__ = (
        CheckConstraint(
            f"decision IN ({', '.join(repr(v.value) for v in ApprovalDecisionType)})",
            name="approval_decisions_decision",
        ),
        Index(
            "ix_approval_decisions_unconsumed_jti",
            "token_jti",
            postgresql_where=text("NOT token_consumed"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    approval_request_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.approval_requests.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    operator_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operator_role: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    token_jti: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    token_consumed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    token_consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class RemediationExecution(Base):
    __tablename__ = "remediation_executions"
    __table_args__ = (
        CheckConstraint(
            f"action_type IN ({', '.join(repr(v.value) for v in RemediationAction)})",
            name="remediation_action_type",
        ),
        CheckConstraint(
            f"status IN ({', '.join(repr(v.value) for v in ExecutionStatus)})",
            name="remediation_status",
        ),
        Index(
            "ix_remediations_incident_executed",
            "incident_id",
            text("executed_at DESC"),
        ),
        {"schema": "aegisops"},
    )

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.incidents.id", ondelete="RESTRICT"),
        nullable=False,
    )
    approval_request_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.approval_requests.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )
    post_health_check_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("aegisops.service_health_checks.id", ondelete="SET NULL"),
        nullable=True,
    )
    action_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resulting_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    execution_result: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
