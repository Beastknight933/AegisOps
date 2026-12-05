"""Persists AgentRun/AgentStep timelines and coordinates TrueForge sessions & turns."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.config import Settings
from aegisops.core.exceptions import NotFoundError, UpstreamUnavailableError
from aegisops.integrations.trueforge_client import TrueForgeAdapter, select_model_route
from aegisops.models.agent_run import AgentRun, AgentStep
from aegisops.models.enums import (
    ActorType,
    IncidentStatus,
    RunStatus,
    StepStatus,
    StepType,
    TelemetryStatus,
)
from aegisops.models.incident import Incident
from aegisops.repositories.incident_repo import IncidentRepository


class InvestigateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(default="aegisops-sre", min_length=2, max_length=64)
    prompt_override: str | None = Field(default=None, max_length=4000)


class AgentStepResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    run_id: UUID
    step_seq: int
    thread_id: str
    step_type: str
    tool_name: str | None = None
    status: str
    duration_ms: int | None = None
    input_summary: dict[str, Any]
    output_summary: dict[str, Any]
    created_at: datetime


class AgentRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    incident_id: UUID
    trueforge_session_id: str | None = None
    trueforge_turn_id: str | None = None
    model_name: str
    status: str
    telemetry_status: str
    attempt_count: int
    memory_hit: bool
    error_message: str | None = None
    runtime_config: dict[str, Any]
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    steps: list[AgentStepResponse] = Field(default_factory=list)


class AgentRunTracker:
    """Starts TrueForge investigations, records AgentStep timelines, and exposes run views."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._inc_repo = IncidentRepository(session)

    async def start_investigation(
        self,
        incident_id: UUID,
        payload: InvestigateRequest,
        *,
        actor_id: str,
        trueforge_adapter: TrueForgeAdapter | None = None,
    ) -> AgentRunResponse:
        incident = await self._session.scalar(
            select(Incident).where(Incident.id == incident_id)
        )
        if incident is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")

        adapter = trueforge_adapter or TrueForgeAdapter(self._settings)
        available_models = await adapter.list_models()
        route = select_model_route(self._settings, available_models)

        session_obj = await adapter.create_session(
            agent_name=payload.agent_name,
            title=f"{incident.external_alert_id}: {incident.title[:80]}",
            metadata={
                "incident_id": str(incident.id),
                "correlation_id": incident.correlation_id,
                "service_name": incident.service_name,
            },
        )
        tf_session_id = str(session_obj.get("id") or session_obj.get("session_id") or "")
        if not tf_session_id:
            raise UpstreamUnavailableError("TrueForge /sessions did not return a session id.")

        prompt = payload.prompt_override or (
            f"Investigate incident {incident.external_alert_id} (id={incident.id}, "
            f"correlation_id={incident.correlation_id}) on service {incident.service_name}: "
            f"{incident.title}. Follow AegisOps 7-step SOP with human approval before mutation."
        )
        turn_obj = await adapter.create_turn(
            session_id=tf_session_id,
            prompt=prompt,
            previous_turn_id="auto",
            stream=False,
        )
        tf_turn_id = str(turn_obj.get("id") or turn_obj.get("turn_id") or "")

        now = datetime.now(timezone.utc)
        run = AgentRun(
            incident_id=incident.id,
            trueforge_session_id=tf_session_id,
            trueforge_turn_id=tf_turn_id or None,
            model_name=route.selected_model,
            status=RunStatus.RUNNING.value,
            telemetry_status=TelemetryStatus.LIVE.value,
            attempt_count=1,
            memory_hit=False,
            runtime_config={
                "model_route": route.model_dump(mode="json"),
                "agent_name": payload.agent_name,
            },
            started_at=now,
        )
        self._session.add(run)
        await self._session.flush()

        step = AgentStep(
            run_id=run.id,
            step_seq=1,
            thread_id="main",
            step_type=StepType.MEMORY_LOOKUP.value,
            tool_name="trueforge.sessions.create_turn",
            status=StepStatus.STARTED.value,
            input_summary={"agent_name": payload.agent_name, "model": route.selected_model},
            output_summary={"trueforge_session_id": tf_session_id, "trueforge_turn_id": tf_turn_id},
        )
        self._session.add(step)

        if incident.status == IncidentStatus.OPEN.value:
            incident.status = IncidentStatus.INVESTIGATING.value
            await self._inc_repo.append_event(
                incident_id=incident.id,
                correlation_id=incident.correlation_id,
                event_type="INVESTIGATION_STARTED",
                actor_type=ActorType.AGENT,
                actor_id=payload.agent_name,
                payload={
                    "run_id": str(run.id),
                    "trueforge_session_id": tf_session_id,
                    "trueforge_turn_id": tf_turn_id,
                    "model_name": route.selected_model,
                },
            )

        await self._session.flush()
        await self._session.refresh(run)
        await self._session.refresh(step)
        resp = AgentRunResponse.model_validate(run)
        resp.steps = [AgentStepResponse.model_validate(step)]
        return resp

    async def get_run(self, run_id: UUID) -> AgentRunResponse:
        run = await self._session.scalar(select(AgentRun).where(AgentRun.id == run_id))
        if run is None:
            raise NotFoundError(f"AgentRun '{run_id}' not found.")
        steps = list(
            (
                await self._session.scalars(
                    select(AgentStep)
                    .where(AgentStep.run_id == run_id)
                    .order_by(AgentStep.step_seq.asc())
                )
            ).all()
        )
        resp = AgentRunResponse.model_validate(run)
        resp.steps = [AgentStepResponse.model_validate(s) for s in steps]
        return resp

    async def format_sse_events(self, run_id: UUID) -> list[str]:
        """Serialize ordered AgentStep timeline into SSE `data:` frames."""
        run_resp = await self.get_run(run_id)
        frames: list[str] = [
            f"event: run.status\ndata: {json.dumps({'run_id': str(run_resp.id), 'status': run_resp.status, 'model': run_resp.model_name})}\n\n"
        ]
        for step in run_resp.steps:
            frames.append(
                f"event: agent.step\ndata: {json.dumps(step.model_dump(mode='json'))}\n\n"
            )
        return frames
