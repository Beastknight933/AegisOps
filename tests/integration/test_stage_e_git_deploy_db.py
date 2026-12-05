"""Stage E integration test: authenticated Streamable HTTP Git/Deploy MCP + DB approval consumption."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import io
import json
import socket
import subprocess
import tarfile
import threading
import time
from uuid import uuid4

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import pytest
from sqlalchemy import select, text
import uvicorn

from aegisops.core.config import Settings
from aegisops.core.security import ApprovalTokenSigner
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import (
    ApprovalDecisionType,
    ApprovalStatus,
    PatchStatus,
    RemediationAction,
    Severity,
)
from aegisops.models.incident import Incident
from aegisops.models.remediation import ApprovalDecision, ApprovalRequest, PatchCandidate
from mcp_servers.git_deploy_mcp.server import create_app as create_git_app
from scripts.init_demo_repo import init_demo_repo


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_git_deploy_mcp_hotfix_rollback_and_db_approval_consumption(tmp_path) -> None:
    cfg = Settings(aegisops_env="test")
    signer = ApprovalTokenSigner(cfg)
    info = init_demo_repo(reset=True)
    good_sha = str(info["good_baseline_sha"])
    suffix = uuid4().hex[:10]
    inc_id = uuid4()
    patch_id = uuid4()
    req_hotfix_id = uuid4()
    req_rb_id = uuid4()

    # Build a clean valid patch + repro test via exported repo bundle
    from mcp_servers.common import compute_patch_sha256
    from mcp_servers.git_deploy_mcp.server import export_repo_bundle

    bundle = json.loads(export_repo_bundle("payment-service"))
    tar_bytes = base64.b64decode(bundle["payload_base64"])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        tar.extractall(tmp_path, filter="data")
    sandbox_repo = tmp_path / "payment-service"
    tax_file = sandbox_repo / "src" / "payment_service" / "tax_calculator.py"
    orig_src = tax_file.read_text(encoding="utf-8")
    fixed_src = orig_src.replace(
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0",
    )
    tax_file.write_text(fixed_src, encoding="utf-8")
    patch_diff = subprocess.run(
        ["git", "diff", "src/"], cwd=sandbox_repo, capture_output=True, text=True, check=True
    ).stdout
    patch_sha = compute_patch_sha256(patch_diff)
    repro_code = (
        "from payment_service import CustomerTier, InvoiceLineItem, InvoiceRequest, calculate_invoice_tax\n\n"
        "def test_b2b_tax_exempt_repro_stage_e():\n"
        "    req = InvoiceRequest(\n"
        "        invoice_id='INV-E-1',\n"
        "        customer_id='ent-e',\n"
        "        customer_tier=CustomerTier.B2B,\n"
        "        is_tax_exempt=True,\n"
        "        tax_exempt_cert_id='EX-E',\n"
        "        items=[InvoiceLineItem(sku='ENT', description='Ent', unit_price=500.0, quantity=1)],\n"
        "    )\n"
        "    res = calculate_invoice_tax(req)\n"
        "    assert res.effective_tax_share == 0.0\n"
    )

    hotfix_token, hotfix_jti = signer.mint(
        approval_id=str(req_hotfix_id),
        incident_id=str(inc_id),
        run_id=f"run-hf-{suffix}",
        action="apply_verified_hotfix",
        service="payment-service",
        approved_by="approver-stage-e",
        patch_sha256=patch_sha,
    )
    rb_token, rb_jti = signer.mint(
        approval_id=str(req_rb_id),
        incident_id=str(inc_id),
        run_id=f"run-rb-{suffix}",
        action="execute_service_rollback",
        service="payment-service",
        approved_by="approver-stage-e",
        target_commit=good_sha,
    )

    # Persist real Incident, PatchCandidate, ApprovalRequests, and ApprovalDecisions in Supabase Postgres
    db = DatabaseManager(cfg)
    try:
        async with db.session_factory() as session:
            now = datetime.now(timezone.utc)
            session.add(
                Incident(
                    id=inc_id,
                    external_alert_id=f"ALT-STAGEE-{suffix}",
                    correlation_id=f"corr-stagee-{suffix}",
                    service_name="payment-service",
                    severity=Severity.CRITICAL.value,
                    status="AWAITING_APPROVAL",
                    title=f"Stage E hotfix & rollback test ({suffix})",
                    alert_payload={"stage": "E"},
                )
            )
            await session.flush()
            session.add(
                PatchCandidate(
                    id=patch_id,
                    incident_id=inc_id,
                    patch_sha256=patch_sha,
                    unified_diff=patch_diff,
                    repro_test_code=repro_code,
                    status=PatchStatus.VERIFIED_FAIL_THEN_PASS.value,
                    changed_files=["src/payment_service/tax_calculator.py"],
                    blast_radius={"risk_level": "LOW"},
                )
            )
            await session.flush()
            session.add(
                ApprovalRequest(
                    id=req_hotfix_id,
                    incident_id=inc_id,
                    patch_candidate_id=patch_id,
                    requested_action=RemediationAction.APPLY_HOTFIX.value,
                    trueforge_thread_id=f"tf-hf-{suffix}",
                    trueforge_tool_call_id=f"tc-hf-{suffix}",
                    status=ApprovalStatus.APPROVED.value,
                    expected_patch_sha256=patch_sha,
                    expires_at=now + timedelta(minutes=15),
                )
            )
            await session.flush()
            session.add(
                ApprovalDecision(
                    approval_request_id=req_hotfix_id,
                    decision=ApprovalDecisionType.ALLOW.value,
                    operator_id="approver-stage-e",
                    operator_role="APPROVER",
                    reason="Approved hotfix after FAIL->PASS proof",
                    token_jti=hotfix_jti,
                    token_consumed=False,
                )
            )
            await session.commit()
    finally:
        await db.close()

    port = _free_port()
    git_server = uvicorn.Server(
        uvicorn.Config(create_git_app(cfg), host="127.0.0.1", port=port, log_level="error")
    )
    t_git = threading.Thread(target=git_server.run, daemon=True)
    t_git.start()

    try:
        for _ in range(50):
            if git_server.started:
                break
            time.sleep(0.1)
        assert git_server.started

        mcp_url = f"http://127.0.0.1:{port}/mcp"

        # 1. Unauthenticated /mcp rejected (401)
        async with httpx.AsyncClient() as anon_client:
            assert (
                await anon_client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            ).status_code == 401

        # 2. Missing approval token -> apply_verified_hotfix rejected; trivial repro rejected
        async with httpx.AsyncClient(
            timeout=30.0,
            headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"},
        ) as auth_no_approval:
            async with streamable_http_client(mcp_url, http_client=auth_no_approval) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    r_health = await session.call_tool("get_service_health", {"service": "payment-service"})
                    assert json.loads(r_health.content[0].text)["status"] == "DEGRADED"

                    r_unapproved = await session.call_tool(
                        "apply_verified_hotfix",
                        {
                            "service": "payment-service",
                            "patch_diff": patch_diff,
                            "repro_test_code": repro_code,
                            "patch_sha256": patch_sha,
                            "incident_id": f"ALT-STAGEE-{suffix}",
                            "verification_summary": "no approval",
                        },
                    )
                    assert r_unapproved.is_error is True
                    assert "Approval" in r_unapproved.content[0].text or "X-AegisOps-Approval-Token" in r_unapproved.content[0].text

                    r_trivial = await session.call_tool(
                        "apply_verified_hotfix",
                        {
                            "service": "payment-service",
                            "patch_diff": patch_diff,
                            "repro_test_code": "def test_always_passes(): assert True\n",
                            "patch_sha256": patch_sha,
                            "incident_id": f"ALT-STAGEE-{suffix}",
                            "verification_summary": "trivial repro",
                            "approval_token": hotfix_token,
                        },
                    )
                    assert r_trivial.is_error is True
                    assert "FAIL->PASS" in r_trivial.content[0].text

        # 3. Valid X-AegisOps-Approval-Token header -> applies hotfix, commits, consumes DB token
        async with httpx.AsyncClient(
            timeout=30.0,
            headers={
                "Authorization": f"Bearer {cfg.resolved_mcp_token()}",
                "X-AegisOps-Approval-Token": hotfix_token,
            },
        ) as auth_approved:
            async with streamable_http_client(mcp_url, http_client=auth_approved) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    r_ok = await session.call_tool(
                        "apply_verified_hotfix",
                        {
                            "service": "payment-service",
                            "patch_diff": patch_diff,
                            "repro_test_code": repro_code,
                            "patch_sha256": patch_sha,
                            "incident_id": f"ALT-STAGEE-{suffix}",
                            "verification_summary": "pytest FAIL->PASS verified",
                        },
                    )
                    assert r_ok.is_error is False, r_ok.content[0].text
                    ok_payload = json.loads(r_ok.content[0].text)
                    assert ok_payload["ok"] is True
                    assert ok_payload["post_deploy_health"] == "HEALTHY"
                    assert ok_payload["approved_by"] == "approver-stage-e"

                    # Replaying exact same header token must now fail
                    r_replay = await session.call_tool(
                        "apply_verified_hotfix",
                        {
                            "service": "payment-service",
                            "patch_diff": patch_diff,
                            "repro_test_code": repro_code,
                            "patch_sha256": patch_sha,
                            "incident_id": f"ALT-STAGEE-{suffix}",
                            "verification_summary": "replay",
                        },
                    )
                    assert r_replay.is_error is True
                    assert "consumed" in r_replay.content[0].text

        # Verify DB token_consumed=True in Supabase Postgres & register rollback approval
        db_check = DatabaseManager(cfg)
        try:
            async with db_check.session_factory() as session:
                hf_dec = await session.scalar(
                    select(ApprovalDecision).where(ApprovalDecision.token_jti == hotfix_jti)
                )
                assert hf_dec is not None
                assert hf_dec.token_consumed is True
                assert hf_dec.token_consumed_at is not None

                now = datetime.now(timezone.utc)
                session.add(
                    ApprovalRequest(
                        id=req_rb_id,
                        incident_id=inc_id,
                        requested_action=RemediationAction.EXECUTE_ROLLBACK.value,
                        trueforge_thread_id=f"tf-rb-{suffix}",
                        trueforge_tool_call_id=f"tc-rb-{suffix}",
                        status=ApprovalStatus.APPROVED.value,
                        target_commit_sha=good_sha,
                        expires_at=now + timedelta(minutes=15),
                    )
                )
                await session.flush()
                session.add(
                    ApprovalDecision(
                        approval_request_id=req_rb_id,
                        decision=ApprovalDecisionType.ALLOW.value,
                        operator_id="approver-stage-e",
                        operator_role="APPROVER",
                        reason="Verified baseline rollback",
                        token_jti=rb_jti,
                        token_consumed=False,
                    )
                )
                await session.commit()
        finally:
            await db_check.close()

        # 4. Reset to degraded commit, test invalid rollback SHA rejected, then execute approved rollback
        init_demo_repo(reset=True)
        async with httpx.AsyncClient(
            timeout=30.0,
            headers={
                "Authorization": f"Bearer {cfg.resolved_mcp_token()}",
                "X-AegisOps-Approval-Token": rb_token,
            },
        ) as auth_rb:
            async with streamable_http_client(mcp_url, http_client=auth_rb) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    r_bad_rb = await session.call_tool(
                        "execute_service_rollback",
                        {
                            "service": "payment-service",
                            "target_commit": "HEAD",
                            "reason": "Trying invalid HEAD rollback",
                            "incident_id": f"ALT-STAGEE-{suffix}",
                        },
                    )
                    assert r_bad_rb.is_error is True

                    r_rb_ok = await session.call_tool(
                        "execute_service_rollback",
                        {
                            "service": "payment-service",
                            "target_commit": good_sha,
                            "reason": "Human approved baseline rollback",
                            "incident_id": f"ALT-STAGEE-{suffix}",
                        },
                    )
                    assert r_rb_ok.is_error is False, r_rb_ok.content[0].text
                    assert json.loads(r_rb_ok.content[0].text)["post_deploy_health"] == "HEALTHY"

        db_verify = DatabaseManager(cfg)
        try:
            async with db_verify.session_factory() as session:
                rb_dec = await session.scalar(
                    select(ApprovalDecision).where(ApprovalDecision.token_jti == rb_jti)
                )
                assert rb_dec is not None and rb_dec.token_consumed is True
        finally:
            await db_verify.close()
    finally:
        git_server.should_exit = True
        t_git.join(timeout=3)
        init_demo_repo(reset=True)
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                try:
                    await conn.execute(
                        text(
                            "DELETE FROM aegisops.approval_decisions "
                            "WHERE approval_request_id IN (:r1, :r2)"
                        ),
                        {"r1": req_hotfix_id, "r2": req_rb_id},
                    )
                    await conn.execute(
                        text("DELETE FROM aegisops.incidents WHERE id = :id"),
                        {"id": inc_id},
                    )
                except Exception:
                    pass
        finally:
            await db_clean.close()
