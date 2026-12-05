"""Pydantic v2 contracts for server-side human approval requests and decisions."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegisops.models.enums import (
    ApprovalDecisionType,
    ApprovalStatus,
    RemediationAction,
)


class ApprovalCreateRequest(BaseModel):
    """Create a pending human approval checkpoint bound to patch hash or rollback commit."""

    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    run_id: UUID | None = None
    patch_candidate_id: UUID | None = None
    requested_action: RemediationAction
    service_name: str = Field(default="payment-service", min_length=3, max_length=64)
    expected_patch_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    target_commit_sha: str | None = Field(default=None, min_length=7, max_length=64)
    trueforge_thread_id: str = Field(default="main", min_length=1, max_length=128)
    trueforge_tool_call_id: str = Field(..., min_length=1, max_length=128)
    presentation_payload: dict[str, Any] = Field(default_factory=dict)
    ttl_seconds: int = Field(default=300, ge=30, le=3600)

    @model_validator(mode="after")
    def validate_action_binding(self) -> "ApprovalCreateRequest":
        if self.requested_action == RemediationAction.APPLY_HOTFIX:
            if not self.expected_patch_sha256 or not self.patch_candidate_id:
                raise ValueError(
                    "APPLY_HOTFIX approval requires patch_candidate_id and expected_patch_sha256."
                )
        elif self.requested_action == RemediationAction.EXECUTE_ROLLBACK:
            if not self.target_commit_sha:
                raise ValueError("EXECUTE_ROLLBACK approval requires target_commit_sha.")
        return self


class ApprovalDecisionSubmitRequest(BaseModel):
    """Human APPROVER/ADMIN decision on a pending approval request."""

    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecisionType
    reason: str = Field(default="", max_length=1000)
    forward_to_trueforge: bool = Field(default=False)


class ApprovalDecisionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    approval_request_id: UUID
    decision: ApprovalDecisionType
    operator_id: str
    operator_role: str
    reason: str
    token_jti: str | None = None
    token_consumed: bool
    token_consumed_at: datetime | None = None
    decided_at: datetime


class ApprovalRequestResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    run_id: UUID | None = None
    patch_candidate_id: UUID | None = None
    requested_action: RemediationAction
    trueforge_thread_id: str
    trueforge_tool_call_id: str
    status: ApprovalStatus
    target_commit_sha: str | None = None
    expected_patch_sha256: str | None = None
    presentation_payload: dict[str, Any]
    expires_at: datetime
    created_at: datetime
    decision: ApprovalDecisionResponse | None = None
    approval_token: str | None = None
