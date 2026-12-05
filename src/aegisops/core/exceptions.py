"""Domain exceptions mapped cleanly to FastAPI HTTP error envelopes."""

from __future__ import annotations

from typing import Any


class AegisOpsError(Exception):
    """Base application exception carrying structured HTTP error metadata."""

    status_code: int = 500
    code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        self.message = message
        self.details = details or {}


class ValidationDomainError(AegisOpsError):
    status_code = 422
    code = "VALIDATION_ERROR"


class AuthenticationError(AegisOpsError):
    status_code = 401
    code = "UNAUTHENTICATED"


class AuthorizationError(AegisOpsError):
    status_code = 403
    code = "FORBIDDEN"


class ApprovalRequiredError(AegisOpsError):
    status_code = 403
    code = "APPROVAL_REQUIRED"


class NotFoundError(AegisOpsError):
    status_code = 404
    code = "NOT_FOUND"


class ConflictError(AegisOpsError):
    status_code = 409
    code = "CONFLICT"


class UpstreamUnavailableError(AegisOpsError):
    status_code = 503
    code = "UPSTREAM_UNAVAILABLE"


class SandboxViolationError(AegisOpsError):
    status_code = 422
    code = "SANDBOX_POLICY_VIOLATION"
