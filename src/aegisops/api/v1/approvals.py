"""FastAPI endpoints for human approval requests and APPROVER/ADMIN decisions."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.api.deps import get_app_settings, get_db_session, require_roles
from aegisops.core.config import Settings
from aegisops.core.logging import trace_id_var
from aegisops.core.security import Principal, Role
from aegisops.schemas.approval import (
    ApprovalCreateRequest,
    ApprovalDecisionSubmitRequest,
    ApprovalRequestResponse,
)
from aegisops.services.approval_service import ApprovalService

router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])


@router.post("", response_model=ApprovalRequestResponse, status_code=status.HTTP_201_CREATED)
async def create_approval_request(
    payload: ApprovalCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.ADMIN)),
) -> ApprovalRequestResponse:
    """Create a pending approval checkpoint bound to patch hash or rollback commit."""
    return await ApprovalService(session, settings).create_approval_request(
        payload,
        actor_id=principal.subject_id,
        request_id=trace_id_var.get() or "req_approval_create",
        source_ip=request.client.host if request.client else None,
    )


@router.get("/{approval_id}", response_model=ApprovalRequestResponse)
async def get_approval_request(
    approval_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> ApprovalRequestResponse:
    """Inspect approval request state, decision, and token consumption status."""
    return await ApprovalService(session, settings).get_approval(approval_id)


@router.post("/{approval_id}/decision", response_model=ApprovalRequestResponse)
async def submit_approval_decision(
    approval_id: UUID,
    payload: ApprovalDecisionSubmitRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    principal: Principal = Depends(require_roles(Role.APPROVER, Role.ADMIN)),
) -> ApprovalRequestResponse:
    """Record explicit human ALLOW/DENY decision and mint single-use HMAC approval token."""
    return await ApprovalService(session, settings).submit_decision(
        approval_id,
        payload,
        principal=principal,
        request_id=trace_id_var.get() or "req_approval_decide",
        source_ip=request.client.host if request.client else None,
    )
