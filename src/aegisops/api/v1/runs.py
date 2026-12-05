"""FastAPI endpoints for initiating TrueForge agent runs and streaming execution events."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.api.deps import get_app_settings, get_db_session, require_roles
from aegisops.core.config import Settings
from aegisops.core.security import Principal, Role
from aegisops.orchestration.run_tracker import (
    AgentRunResponse,
    AgentRunTracker,
    InvestigateRequest,
)

router = APIRouter(tags=["runs"])


@router.post(
    "/api/v1/incidents/{incident_id}/investigate",
    response_model=AgentRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_incident_investigation(
    incident_id: UUID,
    payload: InvestigateRequest,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    principal: Principal = Depends(require_roles(Role.OPERATOR, Role.ADMIN)),
) -> AgentRunResponse:
    """Launch a tracked TrueForge agent investigation session/turn for an incident."""
    return await AgentRunTracker(session, settings).start_investigation(
        incident_id, payload, actor_id=principal.subject_id
    )


@router.get("/api/v1/runs/{run_id}", response_model=AgentRunResponse)
async def get_agent_run(
    run_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> AgentRunResponse:
    """Return tracked AgentRun status and ordered AgentStep trace."""
    return await AgentRunTracker(session, settings).get_run(run_id)


@router.get("/api/v1/runs/{run_id}/events")
async def stream_agent_run_events(
    run_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    _principal: Principal = Depends(
        require_roles(Role.VIEWER, Role.OPERATOR, Role.APPROVER, Role.ADMIN)
    ),
) -> StreamingResponse:
    """Stream SSE execution frames (`text/event-stream`) for an AgentRun."""
    frames = await AgentRunTracker(session, settings).format_sse_events(run_id)

    async def _gen():
        for frame in frames:
            yield frame

    return StreamingResponse(_gen(), media_type="text/event-stream")
