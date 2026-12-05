"""Stage A unit tests: config, security, logging, ORM metadata, and FastAPI foundation."""

from __future__ import annotations

import json
import logging
import time

import httpx
from pydantic import SecretStr
import pytest

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.exceptions import ApprovalRequiredError, AuthenticationError, AuthorizationError
from aegisops.core.logging import JsonLogFormatter, trace_id_var
from aegisops.core.security import (
    ApprovalTokenSigner,
    Role,
    issue_access_token,
    sign_webhook_payload,
    verify_access_token,
    verify_webhook_signature,
)
from aegisops.models import Base


def test_settings_normalizes_postgres_urls_and_enforces_prod_guardrails() -> None:
    cfg = Settings(
        _env_file=None,
        aegisops_env="development",
        database_url=SecretStr("postgres://user:pass@db.example.com:5432/postgres"),
    )
    assert cfg.async_database_url.startswith("postgresql+asyncpg://")

    with pytest.raises(ValueError, match="trueforge"):
        Settings(_env_file=None, database_schema="trueforge")

    with pytest.raises(ValueError, match="Round-1"):
        Settings(_env_file=None, aegisops_primary_model="openai/gpt-4o-mini")

    with pytest.raises(ValueError, match="Wildcard CORS"):
        Settings(
            _env_file=None,
            aegisops_env="production",
            aegisops_demo_mode=False,
            database_ssl_mode="require",
            aegisops_allowed_origins="*",
            aegisops_jwt_secret=SecretStr("x" * 32),
            aegisops_approval_hmac_secret=SecretStr("y" * 32),
            aegisops_webhook_secret=SecretStr("z" * 32),
            mcp_service_token=SecretStr("w" * 32),
        )

    with pytest.raises(ValueError, match="32 characters"):
        Settings(
            _env_file=None,
            aegisops_env="production",
            aegisops_demo_mode=False,
            database_ssl_mode="require",
            aegisops_jwt_secret=SecretStr("short"),
        )


def test_logging_formatter_redacts_secrets() -> None:
    formatter = JsonLogFormatter()
    token = trace_id_var.set("req_test123")
    try:
        rec = logging.LogRecord(
            name="aegisops.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="auth=Bearer eyJhbGciOiJIUzI1NiJ9.abc.def dsn=postgresql+asyncpg://u:supersecret@host/db key=AIzaSyDummySecretValue12345",
            args=(),
            exc_info=None,
        )
        rendered = json.loads(formatter.format(rec))
    finally:
        trace_id_var.reset(token)

    assert rendered["trace_id"] == "req_test123"
    assert "supersecret" not in rendered["message"]
    assert "eyJhbGciOi" not in rendered["message"]
    assert "AIzaSyDummy" not in rendered["message"]
    assert "[REDACTED]" in rendered["message"]


def test_jwt_and_approval_token_signer_enforcement() -> None:
    cfg = Settings(_env_file=None, aegisops_env="test")
    token = issue_access_token(cfg, subject_id="sre-1", role=Role.APPROVER)
    principal = verify_access_token(cfg, token)
    assert principal.subject_id == "sre-1"
    assert principal.role == Role.APPROVER

    with pytest.raises(AuthenticationError):
        verify_access_token(cfg, token + "tamper")

    signer = ApprovalTokenSigner(cfg)
    patch_hash = "a" * 64
    approval_jwt, jti = signer.mint(
        approval_id="app-1",
        incident_id="inc-1",
        run_id="run-1",
        action="APPLY_HOTFIX",
        service="payment-service",
        approved_by="sre-1",
        patch_sha256=patch_hash,
    )
    claims = signer.verify(
        approval_jwt,
        expected_action="APPLY_HOTFIX",
        expected_service="payment-service",
        expected_patch_sha256=patch_hash,
    )
    assert claims.jti == jti
    assert claims.approved_by == "sre-1"

    with pytest.raises(AuthorizationError):
        signer.verify(
            approval_jwt,
            expected_action="APPLY_HOTFIX",
            expected_service="payment-service",
            expected_patch_sha256="b" * 64,
        )

    with pytest.raises(ApprovalRequiredError):
        signer.verify(
            "",
            expected_action="APPLY_HOTFIX",
            expected_service="payment-service",
        )


def test_webhook_hmac_verification_and_replay_window() -> None:
    cfg = Settings(_env_file=None, aegisops_env="test", webhook_replay_window_seconds=60)
    body = b'{"alert":"ALT-1"}'
    now = int(time.time())
    sig = sign_webhook_payload(cfg.resolved_webhook_secret(), now, body)
    assert verify_webhook_signature(cfg, sig, body, now_unix=now) is True
    assert verify_webhook_signature(cfg, sig, b'{"alert":"TAMPER"}', now_unix=now) is False
    assert verify_webhook_signature(cfg, sig, body, now_unix=now + 120) is False


def test_sqlalchemy_metadata_contains_all_15_aegisops_tables() -> None:
    expected = {
        "aegisops.incidents",
        "aegisops.incident_events",
        "aegisops.agent_runs",
        "aegisops.agent_steps",
        "aegisops.incident_memory",
        "aegisops.stack_trace_fingerprints",
        "aegisops.git_commits",
        "aegisops.patch_candidates",
        "aegisops.patch_verifications",
        "aegisops.approval_requests",
        "aegisops.approval_decisions",
        "aegisops.remediation_executions",
        "aegisops.service_health_checks",
        "aegisops.incident_reports",
        "aegisops.audit_logs",
    }
    assert set(Base.metadata.tables.keys()) == expected


@pytest.mark.asyncio
async def test_fastapi_health_ready_and_error_handlers(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = Settings(
        _env_file=None,
        aegisops_env="test",
        database_url=SecretStr("postgresql+asyncpg://aegisops:bad@127.0.0.1:59999/aegisops"),
    )
    app = create_app(cfg)

    async def fake_check_db(_db, *, expected_schema: str = "aegisops"):
        return False, 1.2, "ConnectionRefusedError"

    monkeypatch.setattr("aegisops.api.v1.health.check_database_health", fake_check_db)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_health = await client.get("/healthz")
            assert r_health.status_code == 200
            assert r_health.json()["status"] == "ok"
            assert "X-Request-ID" in r_health.headers

            r_ready = await client.get("/readyz")
            assert r_ready.status_code == 503
            body = r_ready.json()
            assert body["ready"] is False
            assert body["database"]["status"] == "unreachable"
