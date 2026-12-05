"""Server-side human approval workflow, cryptographic token minting, and expiry enforcement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.config import Settings
from aegisops.core.exceptions import (
    ApprovalRequiredError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from aegisops.core.security import ApprovalTokenSigner, Principal
from aegisops.integrations.trueforge_client import TrueForgeAdapter
from aegisops.models.agent_run import AgentRun
from aegisops.models.enums import (
    ActorType,
    ApprovalDecisionType,
    ApprovalStatus,
    PatchStatus,
    RemediationAction,
)
from aegisops.models.incident import Incident
from aegisops.models.remediation import (
    ApprovalDecision,
    ApprovalRequest,
    PatchCandidate,
    PatchVerification,
)
from aegisops.repositories.incident_repo import AuditRepository, IncidentRepository
from aegisops.schemas.approval import (
    ApprovalCreateRequest,
    ApprovalDecisionResponse,
    ApprovalDecisionSubmitRequest,
    ApprovalRequestResponse,
)

_DB_ACTION_TO_MCP_ACTION = {
    RemediationAction.APPLY_HOTFIX.value: "apply_verified_hotfix",
    RemediationAction.EXECUTE_ROLLBACK.value: "execute_service_rollback",
}


class ApprovalService:
    """Enforces bound human approval state transitions and single-use HMAC token minting."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._signer = ApprovalTokenSigner(settings)
        self._inc_repo = IncidentRepository(session)
        self._audit = AuditRepository(session)

    async def create_approval_request(
        self,
        payload: ApprovalCreateRequest,
        *,
        actor_id: str,
        request_id: str,
        source_ip: str | None = None,
    ) -> ApprovalRequestResponse:
        incident = await self._session.scalar(
            select(Incident).where(Incident.id == payload.incident_id)
        )
        if incident is None:
            raise NotFoundError(f"Incident '{payload.incident_id}' not found.")

        if payload.requested_action == RemediationAction.APPLY_HOTFIX:
            cand = await self._session.scalar(
                select(PatchCandidate).where(
                    PatchCandidate.id == payload.patch_candidate_id,
                    PatchCandidate.incident_id == payload.incident_id,
                )
            )
            if cand is None:
                raise NotFoundError(
                    f"PatchCandidate '{payload.patch_candidate_id}' not found for incident."
                )
            if cand.patch_sha256.lower() != (payload.expected_patch_sha256 or "").lower():
                raise ValidationDomainError("Patch SHA-256 does not match PatchCandidate.")
            if cand.status != PatchStatus.VERIFIED_FAIL_THEN_PASS.value:
                raise ApprovalRequiredError(
                    f"Cannot request hotfix approval: candidate status is '{cand.status}', "
                    "not 'VERIFIED_FAIL_THEN_PASS'."
                )
            verif = await self._session.scalar(
                select(PatchVerification).where(
                    PatchVerification.patch_candidate_id == cand.id,
                    PatchVerification.repro_failed_pre_fix.is_(True),
                    PatchVerification.full_suite_passed_post_fix.is_(True),
                )
            )
            if verif is None:
                raise ApprovalRequiredError(
                    "Cannot request hotfix approval without a passing FAIL->PASS PatchVerification record."
                )

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=payload.ttl_seconds)
        pres = dict(payload.presentation_payload)
        pres.setdefault("service_name", payload.service_name)

        req = ApprovalRequest(
            incident_id=payload.incident_id,
            run_id=payload.run_id,
            patch_candidate_id=payload.patch_candidate_id,
            requested_action=payload.requested_action.value,
            trueforge_thread_id=payload.trueforge_thread_id,
            trueforge_tool_call_id=payload.trueforge_tool_call_id,
            status=ApprovalStatus.PENDING.value,
            target_commit_sha=payload.target_commit_sha,
            expected_patch_sha256=(
                payload.expected_patch_sha256.lower()
                if payload.expected_patch_sha256
                else None
            ),
            presentation_payload=pres,
            expires_at=expires_at,
        )
        self._session.add(req)
        try:
            await self._session.flush()
        except IntegrityError as exc:
            raise ConflictError(
                "An active PENDING approval request already exists for this incident."
            ) from exc
        await self._session.refresh(req)

        await self._inc_repo.append_event(
            incident_id=incident.id,
            correlation_id=incident.correlation_id,
            event_type="APPROVAL_REQUESTED",
            actor_type=ActorType.SYSTEM,
            actor_id=actor_id,
            payload={
                "approval_request_id": str(req.id),
                "requested_action": req.requested_action,
                "expected_patch_sha256": req.expected_patch_sha256,
                "target_commit_sha": req.target_commit_sha,
                "expires_at": expires_at.isoformat(),
            },
        )
        await self._audit.record(
            actor_type=ActorType.OPERATOR,
            actor_id=actor_id,
            action="APPROVAL_REQUEST_CREATED",
            resource_type="approval_request",
            resource_id=str(req.id),
            outcome="SUCCESS",
            request_id=request_id,
            source_ip=source_ip,
        )
        return ApprovalRequestResponse.model_validate(req)

    async def get_approval(self, approval_id: UUID) -> ApprovalRequestResponse:
        req = await self._session.scalar(
            select(ApprovalRequest).where(ApprovalRequest.id == approval_id)
        )
        if req is None:
            raise NotFoundError(f"ApprovalRequest '{approval_id}' not found.")

        now = datetime.now(timezone.utc)
        if req.status == ApprovalStatus.PENDING.value and req.expires_at <= now:
            req.status = ApprovalStatus.EXPIRED.value
            await self._session.flush()
            await self._session.refresh(req)

        dec = await self._session.scalar(
            select(ApprovalDecision).where(
                ApprovalDecision.approval_request_id == req.id
            )
        )
        resp = ApprovalRequestResponse.model_validate(req)
        if dec is not None:
            resp.decision = ApprovalDecisionResponse.model_validate(dec)
        return resp

    async def submit_decision(
        self,
        approval_id: UUID,
        payload: ApprovalDecisionSubmitRequest,
        *,
        principal: Principal,
        request_id: str,
        source_ip: str | None = None,
        trueforge_adapter: TrueForgeAdapter | None = None,
    ) -> ApprovalRequestResponse:
        req = await self._session.scalar(
            select(ApprovalRequest)
            .where(ApprovalRequest.id == approval_id)
            .with_for_update()
        )
        if req is None:
            raise NotFoundError(f"ApprovalRequest '{approval_id}' not found.")

        now = datetime.now(timezone.utc)
        if req.status != ApprovalStatus.PENDING.value:
            raise ConflictError(
                f"ApprovalRequest '{approval_id}' is already finalized ({req.status})."
            )
        if req.expires_at <= now:
            req.status = ApprovalStatus.EXPIRED.value
            await self._session.flush()
            raise ApprovalRequiredError(
                f"ApprovalRequest '{approval_id}' expired at {req.expires_at.isoformat()}."
            )

        incident = await self._session.scalar(
            select(Incident).where(Incident.id == req.incident_id)
        )
        service_name = str(
            (req.presentation_payload or {}).get("service_name")
            or (incident.service_name if incident else "payment-service")
        )

        signed_token: str | None = None
        token_jti: str | None = None
        if payload.decision == ApprovalDecisionType.ALLOW:
            mcp_action = _DB_ACTION_TO_MCP_ACTION[req.requested_action]
            signed_token, token_jti = self._signer.mint(
                approval_id=str(req.id),
                incident_id=str(req.incident_id),
                run_id=str(req.run_id or req.incident_id),
                action=mcp_action,
                service=service_name,
                approved_by=principal.subject_id,
                patch_sha256=req.expected_patch_sha256,
                target_commit=req.target_commit_sha,
            )
            req.status = ApprovalStatus.APPROVED.value
        else:
            req.status = ApprovalStatus.DENIED.value

        dec = ApprovalDecision(
            approval_request_id=req.id,
            decision=payload.decision.value,
            operator_id=principal.subject_id,
            operator_role=principal.role.value,
            reason=payload.reason,
            token_jti=token_jti,
            token_consumed=False,
        )
        self._session.add(dec)
        await self._session.flush()
        await self._session.refresh(req)
        await self._session.refresh(dec)

        if incident is not None:
            await self._inc_repo.append_event(
                incident_id=incident.id,
                correlation_id=incident.correlation_id,
                event_type="APPROVAL_DECIDED",
                actor_type=ActorType.OPERATOR,
                actor_id=principal.subject_id,
                payload={
                    "approval_request_id": str(req.id),
                    "requested_action": req.requested_action,
                    "decision": payload.decision.value,
                    "reason": payload.reason,
                },
            )

        await self._audit.record(
            actor_type=ActorType.OPERATOR,
            actor_id=principal.subject_id,
            action=f"APPROVAL_{payload.decision.value}",
            resource_type="approval_request",
            resource_id=str(req.id),
            outcome="SUCCESS",
            request_id=request_id,
            source_ip=source_ip,
            details={"requested_action": req.requested_action, "token_jti": token_jti},
        )

        if payload.forward_to_trueforge and req.run_id is not None:
            run = await self._session.scalar(select(AgentRun).where(AgentRun.id == req.run_id))
            if run and run.trueforge_session_id and run.trueforge_turn_id:
                adapter = trueforge_adapter or TrueForgeAdapter(self._settings)
                await adapter.submit_tool_approval(
                    session_id=run.trueforge_session_id,
                    turn_id=run.trueforge_turn_id,
                    thread_id=req.trueforge_thread_id,
                    tool_call_id=req.trueforge_tool_call_id,
                    allow=payload.decision == ApprovalDecisionType.ALLOW,
                    reason=payload.reason,
                )

        resp = ApprovalRequestResponse.model_validate(req)
        resp.decision = ApprovalDecisionResponse.model_validate(dec)
        resp.approval_token = signed_token
        return resp
