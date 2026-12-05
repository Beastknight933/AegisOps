"""FastAPI endpoints for persistent cross-run incident memory and stack-trace recurrence."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.api.deps import get_db_session, require_roles
from aegisops.core.logging import trace_id_var
from aegisops.core.security import Principal, Role
from aegisops.memory.service import IncidentMemoryService
from aegisops.models.enums import ActorType
from aegisops.repositories.incident_repo import AuditRepository
from aegisops.schemas.memory import (
    FingerprintSummary,
    IncidentRecurrenceResponse,
    MemorySaveInput,
    MemorySaveResponse,
    MemorySearchResponse,
)

router = APIRouter(prefix="/api/v1/memory", tags=["memory"])


@router.get("/search", response_model=MemorySearchResponse)
async def search_incident_memory_endpoint(
    service: str = Query(..., min_length=3, max_length=64),
    q: str = Query(default="", max_length=1000),
    exception_type: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=5, ge=1, le=20),
    session: AsyncSession = Depends(get_db_session),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> MemorySearchResponse:
    """Query PostgreSQL cross-run incident memory with verification evidence (advisory only)."""
    svc = IncidentMemoryService(session)
    return await svc.search_memory(
        service_name=service.strip(),
        query=q.strip(),
        exception_type=exception_type,
        limit=limit,
    )


@router.post("", response_model=MemorySaveResponse, status_code=status.HTTP_201_CREATED)
async def save_incident_memory_endpoint(
    payload: MemorySaveInput,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.ADMIN)),
) -> MemorySaveResponse:
    """Persist stack-trace fingerprint recurrence and verified fix summary in PostgreSQL."""
    svc = IncidentMemoryService(session)
    saved = await svc.save_memory(payload)
    await AuditRepository(session).record(
        actor_type=ActorType.OPERATOR,
        actor_id=principal.subject_id,
        action="MEMORY_SAVED",
        resource_type="incident_memory",
        resource_id=str(saved.memory_id),
        outcome="SUCCESS",
        request_id=trace_id_var.get() or "req_memory",
        source_ip=request.client.host if request.client else None,
        details={
            "fingerprint_sha256": saved.fingerprint_sha256,
            "occurrence_count": saved.occurrence_count,
            "has_verification_evidence": saved.has_verification_evidence,
        },
    )
    return saved


@router.get("/fingerprints", response_model=list[FingerprintSummary])
async def list_fingerprints_endpoint(
    service: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=100),
    session: AsyncSession = Depends(get_db_session),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> list[FingerprintSummary]:
    """List normalized stack-trace fingerprints ranked by occurrence count and recency."""
    return await IncidentMemoryService(session).list_fingerprints(
        service_name=service, limit=limit
    )


@router.get("/fingerprints/{fingerprint_sha256}", response_model=IncidentRecurrenceResponse)
async def get_fingerprint_recurrence_endpoint(
    fingerprint_sha256: str,
    session: AsyncSession = Depends(get_db_session),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> IncidentRecurrenceResponse:
    """Return recurrence history, linked incidents, resolutions, and test verification evidence."""
    return await IncidentMemoryService(session).get_fingerprint_recurrence(fingerprint_sha256)
