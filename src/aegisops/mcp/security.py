"""Server-side Bearer JWT / service-secret enforcement and transport security for MCP."""

from __future__ import annotations

import hmac
from typing import Iterable

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp

from datetime import datetime, timezone

from sqlalchemy import select

from aegisops.core.config import Settings
from aegisops.core.exceptions import ApprovalRequiredError, AuthenticationError, AuthorizationError
from aegisops.core.security import ApprovalTokenSigner, Role, verify_access_token
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import ApprovalDecisionType, ApprovalStatus, RemediationAction
from aegisops.models.remediation import ApprovalDecision, ApprovalRequest


class McpBearerAuthMiddleware(BaseHTTPMiddleware):
    """Require valid MCP_SERVICE_TOKEN or scoped Bearer JWT on all non-health endpoints."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        public_paths: Iterable[str] = ("/healthz",),
        transport_security: TransportSecuritySettings | None = None,
    ) -> None:
        super().__init__(app)
        self._settings = settings
        self._public_paths = set(public_paths)
        self._transport_guard = TransportSecurityMiddleware(
            transport_security or build_transport_security()
        )

    async def dispatch(self, request: Request, call_next):
        if request.url.path in self._public_paths:
            return await call_next(request)

        if self._transport_guard.settings.enable_dns_rebinding_protection:
            if not self._transport_guard._validate_host(request.headers.get("host")):
                return JSONResponse(
                    {"error": "MISDIRECTED_REQUEST", "message": "Invalid Host header."},
                    status_code=421,
                )

        if request.method == "OPTIONS":
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "").strip()
        if not auth_header.lower().startswith("bearer "):
            return JSONResponse(
                {"error": "UNAUTHENTICATED", "message": "Bearer token required for MCP endpoint."},
                status_code=401,
            )

        token = auth_header.split(" ", 1)[1].strip()
        expected_service_secret = self._settings.resolved_mcp_token()
        if hmac.compare_digest(token, expected_service_secret):
            request.state.mcp_principal = "mcp-service-secret"
            request.state.mcp_role = Role.MCP_SERVICE.value
            return await call_next(request)

        try:
            principal = verify_access_token(self._settings, token)
            if principal.role not in {Role.MCP_SERVICE, Role.OPERATOR, Role.APPROVER, Role.ADMIN}:
                return JSONResponse(
                    {"error": "FORBIDDEN", "message": "Role cannot invoke MCP endpoint."},
                    status_code=403,
                )
            request.state.mcp_principal = principal.subject_id
            request.state.mcp_role = principal.role.value
            return await call_next(request)
        except AuthenticationError:
            return JSONResponse(
                {"error": "UNAUTHENTICATED", "message": "Invalid or expired MCP bearer token."},
                status_code=401,
            )


def build_transport_security(extra_hosts: list[str] | None = None) -> TransportSecuritySettings:
    """Enable strict Host/Origin DNS rebinding protection for localhost & compose hosts."""
    allowed = [
        "127.0.0.1:*",
        "localhost:*",
        "observability-mcp:*",
        "git-deploy-mcp:*",
        "testserver",
        "testserver:*",
    ]
    if extra_hosts:
        allowed.extend(extra_hosts)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed,
    )


def apply_mcp_security(app: ASGIApp, settings: Settings) -> None:
    """Attach strict CORS allowlist and mandatory Bearer authentication middleware."""
    app.add_middleware(McpBearerAuthMiddleware, settings=settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-AegisOps-Approval-Token",
            "X-Request-ID",
            "Mcp-Session-Id",
        ],
    )


def verify_server_side_approval_token(
    *,
    settings: Settings,
    approval_token: str | None,
    expected_action: str,
    expected_service: str,
    expected_patch_sha256: str | None = None,
    expected_target_commit: str | None = None,
) -> tuple[str, str]:
    """Validate cryptographic human approval header before any mutating MCP operation.

    Returns (jti, approved_by). Raises ApprovalRequiredError/AuthorizationError on failure.
    """
    signer = ApprovalTokenSigner(settings)
    claims = signer.verify(
        approval_token or "",
        expected_action=expected_action,
        expected_service=expected_service,
        expected_patch_sha256=expected_patch_sha256,
        expected_target_commit=expected_target_commit,
    )
    return claims.jti, claims.approved_by


_ACTION_TO_DB_ENUM = {
    "apply_verified_hotfix": RemediationAction.APPLY_HOTFIX.value,
    "execute_service_rollback": RemediationAction.EXECUTE_ROLLBACK.value,
}


async def check_or_consume_db_approval(
    *,
    settings: Settings,
    token_jti: str,
    expected_action: str,
    expected_patch_sha256: str | None = None,
    expected_target_candidates: set[str] | None = None,
    consume: bool = False,
    require_db_record: bool = False,
) -> bool:
    """Validate and optionally consume an ApprovalDecision row in Supabase PostgreSQL.

    Returns True when a persisted DB decision matched and passed all checks (and was consumed
    if consume=True); returns False only when require_db_record=False and no row exists for token_jti.
    """
    expected_db_action = _ACTION_TO_DB_ENUM.get(expected_action, expected_action)
    db = DatabaseManager(settings)
    try:
        async with db.session_factory() as session:
            stmt = select(ApprovalDecision).where(ApprovalDecision.token_jti == token_jti)
            if consume:
                stmt = stmt.with_for_update()
            decision = await session.scalar(stmt)
            if decision is None:
                if require_db_record:
                    raise ApprovalRequiredError(
                        f"Approval token '{token_jti}' has no backing approval decision in database."
                    )
                return False

            req = await session.scalar(
                select(ApprovalRequest).where(ApprovalRequest.id == decision.approval_request_id)
            )
            if req is None:
                raise AuthorizationError("Backing approval request record missing.")
            if decision.decision != ApprovalDecisionType.ALLOW.value:
                raise AuthorizationError(f"Approval decision was '{decision.decision}', not ALLOW.")
            if req.status != ApprovalStatus.APPROVED.value:
                raise AuthorizationError(f"Approval request status is '{req.status}', not APPROVED.")
            if decision.token_consumed:
                raise AuthorizationError("Approval token has already been consumed.")
            now = datetime.now(timezone.utc)
            if req.expires_at <= now:
                raise ApprovalRequiredError("Approval request has expired.")
            if req.requested_action != expected_db_action:
                raise AuthorizationError("Approval request action does not match tool call.")
            if expected_patch_sha256 is not None:
                if (req.expected_patch_sha256 or "").lower() != expected_patch_sha256.lower():
                    raise AuthorizationError("Approval request patch_sha256 mismatch.")
            if expected_target_candidates is not None:
                if (req.target_commit_sha or "") not in expected_target_candidates:
                    raise AuthorizationError("Approval request target_commit_sha mismatch.")

            if consume:
                decision.token_consumed = True
                decision.token_consumed_at = now
                await session.commit()
            return True
    finally:
        await db.close()
