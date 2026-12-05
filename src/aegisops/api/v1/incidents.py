"""FastAPI v1 endpoints for Stage B incident ingestion, management, and timelines."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.api.deps import (
    get_app_settings,
    get_db_session,
    require_roles,
)
from aegisops.core.config import Settings
from aegisops.core.exceptions import AuthenticationError, AuthorizationError
from aegisops.core.security import (
    Principal,
    Role,
    verify_access_token,
    verify_webhook_signature,
)
from aegisops.models.enums import IncidentStatus
from aegisops.schemas.common import PaginatedResponse
from aegisops.schemas.incident import (
    AlertIngestRequest,
    AlertIngestResponse,
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentEventResponse,
    IncidentResponse,
    IncidentStatusUpdateRequest,
)
from aegisops.services.incident_service import IncidentService

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


async def _authorize_alert_ingest(
    request: Request,
    x_aegisops_signature: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_app_settings),
) -> Principal:
    """Authenticate alert ingestion via HMAC webhook signature OR Operator/Admin JWT."""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        principal = verify_access_token(settings, token)
        if principal.role not in {Role.OPERATOR, Role.APPROVER, Role.ADMIN, Role.MCP_SERVICE}:
            raise AuthorizationError("Role cannot ingest alerts.")
        return principal

    if x_aegisops_signature:
        raw_body = await request.body()
        if verify_webhook_signature(settings, x_aegisops_signature, raw_body):
            return Principal(subject_id="alert-webhook", role=Role.OPERATOR, auth_method="hmac")
        raise AuthenticationError("Invalid or expired webhook HMAC signature.")

    raise AuthenticationError(
        "Alert ingestion requires Bearer JWT or valid X-AegisOps-Signature header."
    )


@router.post("/alerts", response_model=AlertIngestResponse, status_code=status.HTTP_201_CREATED)
async def ingest_alert(
    payload: AlertIngestRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(_authorize_alert_ingest),
    session: AsyncSession = Depends(get_db_session),
) -> AlertIngestResponse:
    """Ingest a monitoring alert (idempotent on external_alert_id + active semantic dedup)."""
    svc = IncidentService(session)
    source_ip = request.client.host if request.client else None
    result = await svc.ingest_alert(payload, actor=principal, source_ip=source_ip)
    if not result.created:
        response.status_code = status.HTTP_200_OK
    return result


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.APPROVER, Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> IncidentResponse:
    """Manually create an incident as an authenticated operator."""
    svc = IncidentService(session)
    source_ip = request.client.host if request.client else None
    return await svc.create_manual_incident(payload, actor=principal, source_ip=source_ip)


@router.get("", response_model=PaginatedResponse[IncidentResponse])
async def list_incidents(
    service_name: str | None = Query(default=None),
    incident_status: IncidentStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN, Role.MCP_SERVICE)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[IncidentResponse]:
    """List incidents with filtering and pagination."""
    svc = IncidentService(session)
    items, total = await svc.list_incidents(
        service_name=service_name, status=incident_status, limit=limit, offset=offset
    )
    return PaginatedResponse[IncidentResponse](
        items=items, total=total, limit=limit, offset=offset
    )


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
async def get_incident(
    incident_id: UUID,
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN, Role.MCP_SERVICE)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> IncidentDetailResponse:
    """Fetch incident details alongside immutable event history."""
    svc = IncidentService(session)
    inc = await svc.get_incident(incident_id)
    events, _ = await svc.list_events(incident_id, limit=50, offset=0)
    return IncidentDetailResponse(incident=inc, events=events)


@router.patch("/{incident_id}", response_model=IncidentResponse)
async def update_incident_status(
    incident_id: UUID,
    payload: IncidentStatusUpdateRequest,
    request: Request,
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.APPROVER, Role.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> IncidentResponse:
    """Validate and apply an incident lifecycle state transition."""
    svc = IncidentService(session)
    source_ip = request.client.host if request.client else None
    return await svc.transition_status(
        incident_id, payload, actor=principal, source_ip=source_ip
    )


@router.get("/{incident_id}/events", response_model=PaginatedResponse[IncidentEventResponse])
async def list_incident_events(
    incident_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN, Role.MCP_SERVICE)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> PaginatedResponse[IncidentEventResponse]:
    """List ordered timeline events for an incident."""
    svc = IncidentService(session)
    items, total = await svc.list_events(incident_id, limit=limit, offset=offset)
    return PaginatedResponse[IncidentEventResponse](
        items=items, total=total, limit=limit, offset=offset
    )
