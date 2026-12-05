"""Async SQLAlchemy 2.x repositories for incidents, timeline events, and audit logs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.models.enums import ActorType, IncidentStatus
from aegisops.models.incident import Incident, IncidentEvent
from aegisops.models.observability import AuditLog

_CLOSED_LIKE_STATUSES = {
    IncidentStatus.REMEDIATED.value,
    IncidentStatus.ROLLED_BACK.value,
    IncidentStatus.CLOSED.value,
}


class IncidentRepository:
    """Data-access layer for `aegisops.incidents` and `aegisops.incident_events`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(
        self, incident_id: UUID, *, for_update: bool = False
    ) -> Incident | None:
        stmt = select(Incident).where(Incident.id == incident_id)
        if for_update:
            stmt = stmt.with_for_update()
        return await self._session.scalar(stmt)

    async def get_by_external_alert_id(self, external_alert_id: str) -> Incident | None:
        stmt = select(Incident).where(Incident.external_alert_id == external_alert_id)
        return await self._session.scalar(stmt)

    async def find_active_duplicate(
        self,
        *,
        service_name: str,
        impacted_endpoint: str,
        correlation_id: str | None = None,
        window_minutes: int = 30,
    ) -> Incident | None:
        """Find an active incident matching service+endpoint or correlation_id within window."""
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        stmt = (
            select(Incident)
            .where(
                Incident.service_name == service_name,
                ~Incident.status.in_(_CLOSED_LIKE_STATUSES),
                Incident.detected_at >= cutoff,
            )
            .order_by(desc(Incident.detected_at))
        )
        candidates = (await self._session.scalars(stmt)).all()
        for inc in candidates:
            if correlation_id and inc.correlation_id == correlation_id:
                return inc
            ep = (inc.alert_payload or {}).get("impacted_endpoint")
            if ep and ep == impacted_endpoint:
                return inc
        return None

    async def list_incidents(
        self,
        *,
        service_name: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[list[Incident], int]:
        filters = []
        if service_name:
            filters.append(Incident.service_name == service_name)
        if status:
            filters.append(Incident.status == status.value)

        count_stmt = select(func.count()).select_from(Incident)
        data_stmt = select(Incident).order_by(desc(Incident.detected_at))
        for f in filters:
            count_stmt = count_stmt.where(f)
            data_stmt = data_stmt.where(f)

        total = int(await self._session.scalar(count_stmt) or 0)
        rows = list(
            (await self._session.scalars(data_stmt.limit(limit).offset(offset))).all()
        )
        return rows, total

    async def create(
        self,
        *,
        external_alert_id: str,
        correlation_id: str,
        service_name: str,
        severity: str,
        status: str,
        title: str,
        alert_payload: dict[str, Any],
        detected_at: datetime | None = None,
    ) -> Incident:
        inc = Incident(
            external_alert_id=external_alert_id,
            correlation_id=correlation_id,
            service_name=service_name,
            severity=severity,
            status=status,
            title=title,
            alert_payload=alert_payload,
            detected_at=detected_at or datetime.now(timezone.utc),
        )
        self._session.add(inc)
        await self._session.flush()
        return inc

    async def append_event(
        self,
        *,
        incident_id: UUID,
        correlation_id: str,
        event_type: str,
        actor_type: ActorType,
        actor_id: str,
        payload: dict[str, Any],
    ) -> IncidentEvent:
        evt = IncidentEvent(
            incident_id=incident_id,
            correlation_id=correlation_id,
            event_type=event_type,
            actor_type=actor_type.value,
            actor_id=actor_id,
            payload=payload,
        )
        self._session.add(evt)
        await self._session.flush()
        return evt

    async def list_events(
        self,
        incident_id: UUID,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[IncidentEvent], int]:
        count_stmt = (
            select(func.count())
            .select_from(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
        )
        total = int(await self._session.scalar(count_stmt) or 0)
        stmt = (
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.occurred_at.asc())
            .limit(limit)
            .offset(offset)
        )
        rows = list((await self._session.scalars(stmt)).all())
        return rows, total


class AuditRepository:
    """Append-only repository for `aegisops.audit_logs`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        actor_type: ActorType,
        actor_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        request_id: str,
        source_ip: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            actor_type=actor_type.value,
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            request_id=request_id,
            source_ip=source_ip,
            details=details or {},
        )
        self._session.add(entry)
        await self._session.flush()
        return entry
