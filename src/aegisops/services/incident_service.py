"""Stage B domain service: incident ingestion, severity, lifecycle, and dedup."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.exceptions import ConflictError, NotFoundError
from aegisops.core.logging import incident_id_var, trace_id_var
from aegisops.core.security import Principal
from aegisops.models.enums import ActorType, IncidentStatus, Severity
from aegisops.models.incident import Incident, IncidentEvent
from aegisops.repositories.incident_repo import AuditRepository, IncidentRepository
from aegisops.schemas.incident import (
    AlertIngestRequest,
    AlertIngestResponse,
    IncidentCreateRequest,
    IncidentEventResponse,
    IncidentResponse,
    IncidentStatusUpdateRequest,
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Legal state transitions preventing invalid or bypassed lifecycle jumps.
ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.OPEN: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.ESCALATED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.PATCH_VERIFIED,
        IncidentStatus.AWAITING_APPROVAL,
        IncidentStatus.ESCALATED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.PATCH_VERIFIED: {
        IncidentStatus.AWAITING_APPROVAL,
        IncidentStatus.ESCALATED,
    },
    IncidentStatus.AWAITING_APPROVAL: {
        IncidentStatus.REMEDIATED,
        IncidentStatus.ROLLED_BACK,
        IncidentStatus.ESCALATED,
        IncidentStatus.INVESTIGATING,
    },
    IncidentStatus.REMEDIATED: {IncidentStatus.CLOSED},
    IncidentStatus.ROLLED_BACK: {IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING},
    IncidentStatus.ESCALATED: {IncidentStatus.INVESTIGATING, IncidentStatus.CLOSED},
    IncidentStatus.CLOSED: set(),
}

_TERMINAL_RESOLUTION_STATES = {
    IncidentStatus.REMEDIATED,
    IncidentStatus.ROLLED_BACK,
    IncidentStatus.CLOSED,
}


class SeverityClassifier:
    """Deterministic SLO-based severity classification engine."""

    @staticmethod
    def classify(
        *,
        service_name: str,
        metric: str,
        current_value: float,
        threshold: float,
        requested_severity: Severity | None = None,
    ) -> tuple[Severity, bool]:
        """Classify severity and report whether primary HTTP 500 > 10% trigger fired."""
        is_primary_trigger = (
            service_name == "payment-service"
            and metric == "http_500_error_rate_pct"
            and current_value > 10.0
        )
        if is_primary_trigger:
            computed = Severity.CRITICAL
        elif "500" in metric and current_value > max(threshold, 10.0):
            computed = Severity.CRITICAL
        elif current_value > threshold * 1.5 or "503" in metric:
            computed = Severity.HIGH
        elif current_value > threshold:
            computed = Severity.MEDIUM
        else:
            computed = Severity.LOW

        if requested_severity is not None:
            if _SEVERITY_RANK[requested_severity] > _SEVERITY_RANK[computed]:
                return requested_severity, is_primary_trigger
        return computed, is_primary_trigger


class IncidentStateMachine:
    """Enforces deterministic legal transitions on Incident statuses."""

    @staticmethod
    def validate_transition(
        current: IncidentStatus, target: IncidentStatus
    ) -> None:
        if current == target:
            return
        allowed = ALLOWED_TRANSITIONS.get(current, set())
        if target not in allowed:
            raise ConflictError(
                f"Illegal incident transition from {current.value} to {target.value}.",
                details={
                    "current_status": current.value,
                    "requested_status": target.value,
                    "allowed_targets": sorted(s.value for s in allowed),
                },
            )


class IncidentService:
    """Coordinates incident ingestion, duplicate suppression, lifecycle, and auditing."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = IncidentRepository(session)
        self._audit = AuditRepository(session)

    @staticmethod
    def generate_correlation_id(service_name: str) -> str:
        prefix = service_name.split("-")[0][:6]
        return f"corr-{prefix}-{uuid4().hex[:8]}"

    async def ingest_alert(
        self,
        request: AlertIngestRequest,
        *,
        actor: Principal,
        source_ip: str | None = None,
    ) -> AlertIngestResponse:
        """Ingest alert idempotently with semantic dedup and severity classification."""
        severity, primary_breach = SeverityClassifier.classify(
            service_name=request.service_name,
            metric=request.metric,
            current_value=request.current_value,
            threshold=request.threshold,
            requested_severity=request.severity,
        )
        correlation_id = request.correlation_id or self.generate_correlation_id(
            request.service_name
        )
        actor_type = (
            ActorType.WEBHOOK if actor.auth_method == "hmac" else ActorType.OPERATOR
        )

        # 1. Exact idempotency check by external_alert_id
        existing_exact = await self._repo.get_by_external_alert_id(
            request.external_alert_id
        )
        if existing_exact is not None:
            evt = await self._repo.append_event(
                incident_id=existing_exact.id,
                correlation_id=existing_exact.correlation_id,
                event_type="DUPLICATE_ALERT_RECEIVED",
                actor_type=actor_type,
                actor_id=actor.subject_id,
                payload={
                    "external_alert_id": request.external_alert_id,
                    "metric": request.metric,
                    "current_value": request.current_value,
                },
            )
            await self._audit.record(
                actor_type=actor_type,
                actor_id=actor.subject_id,
                action="incident.alert.deduplicated_exact",
                resource_type="incident",
                resource_id=str(existing_exact.id),
                outcome="SUPPRESSED",
                request_id=trace_id_var.get(),
                source_ip=source_ip,
                details={"external_alert_id": request.external_alert_id},
            )
            return AlertIngestResponse(
                created=False,
                duplicate_suppressed=True,
                primary_slo_breached=primary_breach,
                incident=IncidentResponse.model_validate(existing_exact),
                event_id=evt.id,
                duplicate_reason="Matching external_alert_id already ingested",
            )

        # 2. Semantic open-window deduplication (same service + impacted endpoint)
        if not request.force_new:
            active_dup = await self._repo.find_active_duplicate(
                service_name=request.service_name,
                impacted_endpoint=request.impacted_endpoint,
                correlation_id=request.correlation_id,
            )
            if active_dup is not None:
                merged_payload = dict(active_dup.alert_payload or {})
                suppressed_ids = list(merged_payload.get("suppressed_alert_ids", []))
                suppressed_ids.append(request.external_alert_id)
                merged_payload["suppressed_alert_ids"] = suppressed_ids
                merged_payload["latest_current_value"] = request.current_value
                active_dup.alert_payload = merged_payload
                await self._session.flush()
                await self._session.refresh(active_dup)

                evt = await self._repo.append_event(
                    incident_id=active_dup.id,
                    correlation_id=active_dup.correlation_id,
                    event_type="DUPLICATE_ALERT_SUPPRESSED",
                    actor_type=actor_type,
                    actor_id=actor.subject_id,
                    payload={
                        "suppressed_external_alert_id": request.external_alert_id,
                        "impacted_endpoint": request.impacted_endpoint,
                        "current_value": request.current_value,
                    },
                )
                await self._audit.record(
                    actor_type=actor_type,
                    actor_id=actor.subject_id,
                    action="incident.alert.deduplicated_semantic",
                    resource_type="incident",
                    resource_id=str(active_dup.id),
                    outcome="SUPPRESSED",
                    request_id=trace_id_var.get(),
                    source_ip=source_ip,
                    details={
                        "external_alert_id": request.external_alert_id,
                        "active_incident_id": str(active_dup.id),
                    },
                )
                return AlertIngestResponse(
                    created=False,
                    duplicate_suppressed=True,
                    primary_slo_breached=primary_breach,
                    incident=IncidentResponse.model_validate(active_dup),
                    event_id=evt.id,
                    duplicate_reason="Active open incident already exists for service and endpoint",
                )

        # 3. Create new incident + initial event atomically
        title = request.title or (
            f"{severity.value}: {request.service_name} {request.metric}="
            f"{request.current_value} (threshold={request.threshold})"
        )
        alert_payload: dict[str, Any] = {
            "metric": request.metric,
            "current_value": request.current_value,
            "threshold": request.threshold,
            "impacted_endpoint": request.impacted_endpoint,
            "primary_slo_breached": primary_breach,
            "summary": request.summary,
            "raw_payload": request.payload,
        }
        try:
            async with self._session.begin_nested():
                inc = await self._repo.create(
                    external_alert_id=request.external_alert_id,
                    correlation_id=correlation_id,
                    service_name=request.service_name,
                    severity=severity.value,
                    status=IncidentStatus.OPEN.value,
                    title=title,
                    alert_payload=alert_payload,
                    detected_at=request.detected_at,
                )
        except IntegrityError:
            # Concurrent race on same external_alert_id
            raced = await self._repo.get_by_external_alert_id(request.external_alert_id)
            assert raced is not None
            evt = await self._repo.append_event(
                incident_id=raced.id,
                correlation_id=raced.correlation_id,
                event_type="DUPLICATE_ALERT_RECEIVED",
                actor_type=actor_type,
                actor_id=actor.subject_id,
                payload={"external_alert_id": request.external_alert_id},
            )
            return AlertIngestResponse(
                created=False,
                duplicate_suppressed=True,
                primary_slo_breached=primary_breach,
                incident=IncidentResponse.model_validate(raced),
                event_id=evt.id,
                duplicate_reason="Concurrent duplicate external_alert_id",
            )

        tok = incident_id_var.set(str(inc.id))
        try:
            evt = await self._repo.append_event(
                incident_id=inc.id,
                correlation_id=correlation_id,
                event_type="ALERT_INGESTED",
                actor_type=actor_type,
                actor_id=actor.subject_id,
                payload={
                    "external_alert_id": request.external_alert_id,
                    "severity": severity.value,
                    "metric": request.metric,
                    "current_value": request.current_value,
                    "threshold": request.threshold,
                    "primary_slo_breached": primary_breach,
                },
            )
            await self._audit.record(
                actor_type=actor_type,
                actor_id=actor.subject_id,
                action="incident.alert.ingested",
                resource_type="incident",
                resource_id=str(inc.id),
                outcome="CREATED",
                request_id=trace_id_var.get(),
                source_ip=source_ip,
                details={
                    "external_alert_id": request.external_alert_id,
                    "service_name": request.service_name,
                    "severity": severity.value,
                },
            )
        finally:
            incident_id_var.reset(tok)

        return AlertIngestResponse(
            created=True,
            duplicate_suppressed=False,
            primary_slo_breached=primary_breach,
            incident=IncidentResponse.model_validate(inc),
            event_id=evt.id,
        )

    async def create_manual_incident(
        self,
        request: IncidentCreateRequest,
        *,
        actor: Principal,
        source_ip: str | None = None,
    ) -> IncidentResponse:
        """Create an operator-initiated incident cleanly."""
        ext_id = request.external_alert_id or f"MAN-{uuid4().hex[:12].upper()}"
        correlation_id = request.correlation_id or self.generate_correlation_id(
            request.service_name
        )
        existing = await self._repo.get_by_external_alert_id(ext_id)
        if existing is not None:
            raise ConflictError(
                f"Incident with external_alert_id '{ext_id}' already exists."
            )

        severity = request.severity
        if (
            request.service_name == "payment-service"
            and request.error_rate_pct is not None
            and request.error_rate_pct > 10.0
        ):
            severity = Severity.CRITICAL

        inc = await self._repo.create(
            external_alert_id=ext_id,
            correlation_id=correlation_id,
            service_name=request.service_name,
            severity=severity.value,
            status=IncidentStatus.OPEN.value,
            title=request.title,
            alert_payload={
                "impacted_endpoint": request.impacted_endpoint,
                "error_rate_pct": request.error_rate_pct,
                "metadata": request.metadata,
            },
        )
        await self._repo.append_event(
            incident_id=inc.id,
            correlation_id=correlation_id,
            event_type="INCIDENT_CREATED",
            actor_type=ActorType.OPERATOR,
            actor_id=actor.subject_id,
            payload={"severity": severity.value, "title": request.title},
        )
        await self._audit.record(
            actor_type=ActorType.OPERATOR,
            actor_id=actor.subject_id,
            action="incident.created",
            resource_type="incident",
            resource_id=str(inc.id),
            outcome="CREATED",
            request_id=trace_id_var.get(),
            source_ip=source_ip,
            details={"service_name": request.service_name, "severity": severity.value},
        )
        return IncidentResponse.model_validate(inc)

    async def get_incident(self, incident_id: UUID) -> IncidentResponse:
        inc = await self._repo.get_by_id(incident_id)
        if inc is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")
        return IncidentResponse.model_validate(inc)

    async def list_incidents(
        self,
        *,
        service_name: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[list[IncidentResponse], int]:
        rows, total = await self._repo.list_incidents(
            service_name=service_name, status=status, limit=limit, offset=offset
        )
        return [IncidentResponse.model_validate(r) for r in rows], total

    async def transition_status(
        self,
        incident_id: UUID,
        request: IncidentStatusUpdateRequest,
        *,
        actor: Principal,
        source_ip: str | None = None,
    ) -> IncidentResponse:
        """Transition incident status under row-level lock with full event/audit trail."""
        inc = await self._repo.get_by_id(incident_id, for_update=True)
        if inc is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")

        current_status = IncidentStatus(inc.status)
        IncidentStateMachine.validate_transition(current_status, request.status)

        inc.status = request.status.value
        if request.suspect_commit_id is not None:
            inc.suspect_commit_id = request.suspect_commit_id
        if request.fingerprint_id is not None:
            inc.fingerprint_id = request.fingerprint_id
        if request.status in _TERMINAL_RESOLUTION_STATES and inc.resolved_at is None:
            inc.resolved_at = datetime.now(timezone.utc)

        await self._session.flush()
        await self._session.refresh(inc)
        await self._repo.append_event(
            incident_id=inc.id,
            correlation_id=inc.correlation_id,
            event_type="STATUS_TRANSITION",
            actor_type=ActorType.OPERATOR,
            actor_id=actor.subject_id,
            payload={
                "from_status": current_status.value,
                "to_status": request.status.value,
                "reason": request.reason,
            },
        )
        await self._audit.record(
            actor_type=ActorType.OPERATOR,
            actor_id=actor.subject_id,
            action="incident.status_updated",
            resource_type="incident",
            resource_id=str(inc.id),
            outcome="SUCCEEDED",
            request_id=trace_id_var.get(),
            source_ip=source_ip,
            details={
                "from_status": current_status.value,
                "to_status": request.status.value,
                "reason": request.reason,
            },
        )
        return IncidentResponse.model_validate(inc)

    async def list_events(
        self,
        incident_id: UUID,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[IncidentEventResponse], int]:
        inc = await self._repo.get_by_id(incident_id)
        if inc is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")
        rows, total = await self._repo.list_events(
            incident_id, limit=limit, offset=offset
        )
        return [IncidentEventResponse.model_validate(r) for r in rows], total
