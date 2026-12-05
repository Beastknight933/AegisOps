"""FastAPI dependency injection providers for Settings, DB sessions, and RBAC."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from aegisops.core.config import Settings
from aegisops.core.exceptions import AuthenticationError, AuthorizationError
from aegisops.core.security import (
    ApprovalTokenSigner,
    Principal,
    Role,
    verify_access_token,
)
from aegisops.database.session import DatabaseManager

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    """Resolve app-scoped Settings initialized in FastAPI state."""
    return request.app.state.settings  # type: ignore[no-any-return]


def get_db_manager(request: Request) -> DatabaseManager:
    """Resolve app-scoped DatabaseManager initialized in lifespan."""
    return request.app.state.db_manager  # type: ignore[no-any-return]


async def get_db_session(
    db_manager: DatabaseManager = Depends(get_db_manager),
) -> AsyncIterator[AsyncSession]:
    """Provide transactional AsyncSession per request."""
    async for session in db_manager.session():
        yield session


def get_approval_signer(
    settings: Settings = Depends(get_app_settings),
) -> ApprovalTokenSigner:
    """Provide configured cryptographic ApprovalTokenSigner."""
    return ApprovalTokenSigner(settings)


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    settings: Settings = Depends(get_app_settings),
) -> Principal:
    """Authenticate Bearer JWT and extract caller Principal."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Bearer authentication required.")
    return verify_access_token(settings, credentials.credentials)


def require_roles(*allowed_roles: Role) -> Callable[[Principal], Principal]:
    """Enforce RBAC role membership for protected FastAPI endpoints."""
    allowed = set(allowed_roles)

    def _dependency(
        principal: Principal = Depends(get_current_principal),
    ) -> Principal:
        if principal.role not in allowed:
            raise AuthorizationError(
                f"Role '{principal.role.value}' is not authorized for this operation.",
                details={"required_roles": sorted(r.value for r in allowed)},
            )
        return principal

    return _dependency
