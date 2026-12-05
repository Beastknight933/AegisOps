"""Authentication, RBAC roles, webhook HMAC verification, and approval token signing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import time
from typing import Any
from uuid import uuid4

import jwt
from pydantic import BaseModel, ConfigDict

from .config import Settings
from .exceptions import ApprovalRequiredError, AuthenticationError, AuthorizationError


class Role(str, Enum):
    """RBAC roles ordered cleanly across API and internal service boundaries."""

    VIEWER = "viewer"
    OPERATOR = "operator"
    APPROVER = "approver"
    ADMIN = "admin"
    MCP_SERVICE = "mcp_service"


class Principal(BaseModel):
    """Authenticated caller identity extracted from verified bearer JWT or webhook."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject_id: str
    role: Role
    auth_method: str = "jwt"


class ApprovalTokenClaims(BaseModel):
    """Claims embedded in a single-use short-lived human approval token."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    jti: str
    approval_id: str
    incident_id: str
    run_id: str
    action: str
    service: str
    patch_sha256: str | None = None
    target_commit: str | None = None
    approved_by: str


def issue_access_token(
    settings: Settings,
    *,
    subject_id: str,
    role: Role,
    ttl_seconds: int = 3600,
) -> str:
    """Issue a signed HS256 JWT for operators, approvers, or internal MCP services."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject_id,
        "role": role.value,
        "iss": "aegisops",
        "aud": "aegisops-api",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, settings.resolved_jwt_secret(), algorithm="HS256")


def verify_access_token(
    settings: Settings, token: str, *, expected_audience: str = "aegisops-api"
) -> Principal:
    """Verify Bearer JWT signature, expiry, issuer, audience, and RBAC role."""
    try:
        decoded = jwt.decode(
            token,
            settings.resolved_jwt_secret(),
            algorithms=["HS256"],
            audience=expected_audience,
            issuer="aegisops",
        )
        sub = str(decoded.get("sub", "")).strip()
        role_raw = str(decoded.get("role", "")).strip()
        if not sub:
            raise AuthenticationError("Token missing subject claim.")
        role = Role(role_raw)
        return Principal(subject_id=sub, role=role, auth_method="jwt")
    except (jwt.PyJWTError, ValueError) as exc:
        raise AuthenticationError(f"Invalid or expired bearer token: {exc}") from exc


class ApprovalTokenSigner:
    """Cryptographic minter and verifier for human-approved remediation tokens."""

    def __init__(self, settings: Settings) -> None:
        self._secret = settings.resolved_approval_secret()
        self._ttl_seconds = settings.approval_token_ttl_seconds

    def mint(
        self,
        *,
        approval_id: str,
        incident_id: str,
        run_id: str,
        action: str,
        service: str,
        approved_by: str,
        patch_sha256: str | None = None,
        target_commit: str | None = None,
        token_jti: str | None = None,
    ) -> tuple[str, str]:
        """Return (signed_jwt, jti) bound strictly to a single remediation payload."""
        jti = token_jti or str(uuid4())
        now = datetime.now(timezone.utc)
        claims: dict[str, Any] = {
            "jti": jti,
            "approval_id": approval_id,
            "incident_id": incident_id,
            "run_id": run_id,
            "action": action,
            "service": service,
            "patch_sha256": patch_sha256,
            "target_commit": target_commit,
            "approved_by": approved_by,
            "iss": "aegisops",
            "aud": "aegisops-mcp",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=self._ttl_seconds)).timestamp()),
        }
        token = jwt.encode(claims, self._secret, algorithm="HS256")
        return token, jti

    def verify(
        self,
        token: str,
        *,
        expected_action: str,
        expected_service: str,
        expected_patch_sha256: str | None = None,
        expected_target_commit: str | None = None,
    ) -> ApprovalTokenClaims:
        """Validate approval token integrity and bind claims strictly to arguments."""
        if not token:
            raise ApprovalRequiredError("Missing X-AegisOps-Approval-Token header.")
        try:
            decoded = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience="aegisops-mcp",
                issuer="aegisops",
            )
            claims = ApprovalTokenClaims(
                jti=str(decoded["jti"]),
                approval_id=str(decoded["approval_id"]),
                incident_id=str(decoded["incident_id"]),
                run_id=str(decoded["run_id"]),
                action=str(decoded["action"]),
                service=str(decoded["service"]),
                patch_sha256=decoded.get("patch_sha256"),
                target_commit=decoded.get("target_commit"),
                approved_by=str(decoded["approved_by"]),
            )
        except (jwt.PyJWTError, KeyError, ValueError) as exc:
            raise ApprovalRequiredError(f"Invalid or expired approval token: {exc}") from exc

        if claims.action != expected_action or claims.service != expected_service:
            raise AuthorizationError(
                "Approval token action or service does not match requested operation."
            )
        if expected_patch_sha256 is not None and claims.patch_sha256 != expected_patch_sha256:
            raise AuthorizationError("Approval token patch_sha256 does not match submitted diff.")
        if expected_target_commit is not None and claims.target_commit != expected_target_commit:
            raise AuthorizationError(
                "Approval token target_commit does not match requested rollback target."
            )
        return claims


def sign_webhook_payload(secret: str, timestamp: int, raw_body: bytes) -> str:
    """Create X-AegisOps-Signature header value (`t=<unix>,v1=<hex>`)."""
    signed_content = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_webhook_signature(
    settings: Settings,
    signature_header: str | None,
    raw_body: bytes,
    *,
    now_unix: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 alert webhook signature within replay window."""
    if not signature_header:
        return False
    parts = {}
    for item in signature_header.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip()] = v.strip()
    if "t" not in parts or "v1" not in parts:
        return False
    try:
        ts = int(parts["t"])
    except ValueError:
        return False

    current = now_unix if now_unix is not None else int(time.time())
    if abs(current - ts) > settings.webhook_replay_window_seconds:
        return False

    secret = settings.resolved_webhook_secret()
    signed_content = f"{ts}.".encode("utf-8") + raw_body
    expected_digest = hmac.new(
        secret.encode("utf-8"), signed_content, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected_digest, parts["v1"])
