"""Stage D unit & HTTP security tests for Observability MCP."""

from __future__ import annotations

import json

import httpx
import pytest

from aegisops.core.config import Settings
from aegisops.core.security import Role, issue_access_token
from aegisops.memory.service import StackTraceNormalizer
from mcp_servers.common import (
    STATE_PATH,
    read_state,
    update_state,
    validate_commit_sha,
    validate_service_name,
)
from mcp_servers.observability_mcp.server import (
    create_app as create_obs_app,
    get_log_archive_info,
    get_rotated_log_archive,
    query_live_metrics,
)


def test_common_validation_blocks_traversal_and_complex_git_revs() -> None:
    with pytest.raises(ValueError):
        validate_service_name("../payment-service")
    with pytest.raises(ValueError):
        validate_service_name("unknown-service")
    with pytest.raises(ValueError):
        validate_service_name("")

    assert validate_commit_sha("HEAD") == "HEAD"
    assert validate_commit_sha("a1b2c3d") == "a1b2c3d"
    assert validate_commit_sha("0123456789abcdef0123456789abcdef01234567")
    for bad in ("--exec=whoami", "HEAD; rm -rf /", "HEAD~1", "main..HEAD", "refs/heads/main", "abc"):
        with pytest.raises(ValueError):
            validate_commit_sha(bad)


def test_common_atomic_state_lock_and_write() -> None:
    original = read_state()
    try:
        updated = update_state({"metrics_503_fault": False})
        assert updated["metrics_503_fault"] is False
        assert read_state()["metrics_503_fault"] is False
        tmp_leftovers = list(STATE_PATH.parent.glob("*.tmp"))
        assert tmp_leftovers == []
    finally:
        update_state({"metrics_503_fault": original.get("metrics_503_fault", True)})


def test_metrics_503_fault_and_archived_log_failover_sync() -> None:
    original = read_state()
    try:
        update_state({"metrics_503_fault": True})
        with pytest.raises(RuntimeError, match="503"):
            query_live_metrics("payment-service", 15)

        meta = json.loads(get_log_archive_info("payment-service"))
        assert meta["service"] == "payment-service"
        assert meta["archives"][0]["line_count"] == 6800

        raw_log = get_rotated_log_archive("payment-service", "latest")
        assert "ZeroDivisionError" in raw_log
        assert len(raw_log.splitlines()) == 6800

        update_state({"metrics_503_fault": False})
        live = json.loads(query_live_metrics("payment-service", 15))
        assert live["service"] == "payment-service"
        assert live["status"] == "DEGRADED"
        assert live["http_500_rate_pct"] > 10.0
    finally:
        update_state({"metrics_503_fault": original.get("metrics_503_fault", True)})


def test_stack_trace_normalizer_is_deterministic() -> None:
    t1 = (
        'Traceback (most recent call last):\n'
        '  File "src/payment_service/invoice_api.py", line 29, in handle_calculate_tax\n'
        '  File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\n'
        'ZeroDivisionError: float division by zero at INV-123 obj 0x7f1234abcd'
    )
    t2 = (
        'Traceback (most recent call last):\n'
        '  File "src/payment_service/invoice_api.py", line 99, in handle_calculate_tax\n'
        '  File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\n'
        'ZeroDivisionError: float division by zero at INV-9999 obj 0xdeadbeef'
    )
    sha1, norm1 = StackTraceNormalizer.fingerprint_sha256(
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        raw_trace=t1,
    )
    sha2, norm2 = StackTraceNormalizer.fingerprint_sha256(
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        raw_trace=t2,
    )
    assert sha1 == sha2
    assert norm1 == norm2
    assert "<HEX>" in norm1
    assert "<ID>" in norm1


@pytest.mark.asyncio
async def test_obs_http_security_auth_cors_and_fault_toggle() -> None:
    cfg = Settings(
        aegisops_env="test",
        aegisops_mcp_service_secret="unit-obs-mcp-secret-xyz",
        aegisops_cors_allowed_origins="http://localhost:5173",
    )
    app = create_obs_app(cfg)
    viewer_jwt = issue_access_token(cfg, subject_id="viewer-d", role=Role.VIEWER)
    op_jwt = issue_access_token(cfg, subject_id="operator-d", role=Role.OPERATOR)
    original = read_state()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as client:
                # Public health probe works without auth
                r_health = await client.get("/healthz")
                assert r_health.status_code == 200

                # Protected endpoints reject unauthenticated calls with 401
                assert (await client.get("/api/state")).status_code == 401
                assert (await client.post("/api/fault", json={"metrics_503_fault": False})).status_code == 401
                assert (await client.post("/mcp", json={})).status_code == 401

                # Insufficient role (VIEWER) is forbidden (403)
                r_viewer = await client.get(
                    "/api/state",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r_viewer.status_code == 403

                # Untrusted CORS origin is NOT granted Access-Control-Allow-Origin
                r_cors_bad = await client.options(
                    "/mcp",
                    headers={
                        "Origin": "https://evil.attacker.example",
                        "Access-Control-Request-Method": "POST",
                    },
                )
                assert r_cors_bad.headers.get("access-control-allow-origin") != "https://evil.attacker.example"

                # Allowed CORS origin succeeds on preflight
                r_cors_ok = await client.options(
                    "/mcp",
                    headers={
                        "Origin": "http://localhost:5173",
                        "Access-Control-Request-Method": "POST",
                    },
                )
                assert r_cors_ok.headers.get("access-control-allow-origin") == "http://localhost:5173"

                # DNS rebinding Host check rejects untrusted Host header
                r_rebinding = await client.get(
                    "/api/state",
                    headers={
                        "Authorization": f"Bearer {op_jwt}",
                        "Host": "evil.attacker.com:8001",
                    },
                )
                assert r_rebinding.status_code in {400, 421}

                # Valid operator Bearer token can toggle metrics 503 fault cleanly
                r_fault_off = await client.post(
                    "/api/fault",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={"metrics_503_fault": False},
                )
                assert r_fault_off.status_code == 200
                assert r_fault_off.json()["metrics_503_fault"] is False

                r_state = await client.get(
                    "/api/state",
                    headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"},
                )
                assert r_state.status_code == 200
                assert r_state.json()["state"]["metrics_503_fault"] is False

                # APPROVER cannot mutate synthetic fault toggle (403)
                approver_jwt = issue_access_token(cfg, subject_id="approver-d", role=Role.APPROVER)
                r_approver_fault = await client.post(
                    "/api/fault",
                    headers={"Authorization": f"Bearer {approver_jwt}"},
                    json={"metrics_503_fault": True},
                )
                assert r_approver_fault.status_code == 403
    finally:
        update_state({"metrics_503_fault": original.get("metrics_503_fault", True)})
