"""FastAPI endpoints for generating and inspecting sub-2-minute SRE incident briefs."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.api.deps import get_db_session, require_roles
from aegisops.core.logging import trace_id_var
from aegisops.core.security import Principal, Role
from aegisops.models.enums import ActorType
from aegisops.reporting.brief_compiler import IncidentBriefCompiler
from aegisops.repositories.incident_repo import AuditRepository
from aegisops.schemas.report import IncidentReportResponse

router = APIRouter(prefix="/api/v1/incidents", tags=["reports"])


@router.get("/{incident_id}/report", response_model=IncidentReportResponse)
async def get_incident_report(
    incident_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> IncidentReportResponse:
    """Return existing sub-2-minute report for `incident_id`, compiling from DB evidence if missing."""
    return await IncidentBriefCompiler(session).compile_and_store(
        incident_id, regenerate=False
    )


@router.post(
    "/{incident_id}/report",
    response_model=IncidentReportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def regenerate_incident_report(
    incident_id: UUID,
    request: Request,
    regenerate: bool = Query(default=True),
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.ADMIN)),
) -> IncidentReportResponse:
    """Compile or refresh persisted incident report in Supabase PostgreSQL."""
    report = await IncidentBriefCompiler(session).compile_and_store(
        incident_id, regenerate=regenerate
    )
    await AuditRepository(session).record(
        actor_type=ActorType.OPERATOR,
        actor_id=principal.subject_id,
        action="REPORT_COMPILED",
        resource_type="incident_report",
        resource_id=str(report.id),
        outcome="SUCCESS",
        request_id=trace_id_var.get() or "req_report",
        source_ip=request.client.host if request.client else None,
        details={
            "incident_id": str(incident_id),
            "estimated_read_seconds": report.estimated_read_seconds,
            "reused_cached": report.reused_cached,
        },
    )
    return report
