"""Phase 4 QA Suite: 15-step E2E scenario, concurrent adversarial approval checks, resilience & perf."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import threading
import time
from uuid import UUID, uuid4

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import pytest
from sqlalchemy import text
import uvicorn

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.security import Role, issue_access_token, sign_webhook_payload
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import ApprovalStatus, RemediationAction, Severity
from aegisops.models.incident import Incident
from aegisops.models.remediation import ApprovalRequest
from aegisops.sandbox.runner import (
    SandboxVerifierService,
    checkout_isolated_workspace,
    cluster_logs_sandboxed,
    generate_clean_unified_diff,
)
from aegisops.schemas.sandbox import SandboxVerificationRequest
from mcp_servers.common import REPO_DIR, read_state, update_state
from mcp_servers.git_deploy_mcp.server import create_app as create_git_app
from mcp_servers.observability_mcp.server import create_app as create_obs_app
from payment_service.http_app import create_payment_app
from scripts.init_demo_repo import init_demo_repo


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_phase4_complete_15_step_e2e_scenario_and_timings(tmp_path: Path) -> None:
    t_total_start = time.perf_counter()
    timings_ms: dict[str, float] = {}

    init_demo_repo(reset=True)
    orig_state = read_state()
    update_state({"metrics_503_fault": True})

    cfg = Settings(aegisops_env="test", aegisops_runtime_dir=tmp_path / "runtime")
    app = create_app(cfg)
    pay_app = create_payment_app()

    op_jwt = issue_access_token(cfg, subject_id="qa-op", role=Role.OPERATOR)
    approver_jwt = issue_access_token(cfg, subject_id="qa-approver", role=Role.APPROVER)
    viewer_jwt = issue_access_token(cfg, subject_id="qa-viewer", role=Role.VIEWER)

    suffix = uuid4().hex[:10]
    inc_id: UUID | None = None
    fp_id: UUID | None = None

    obs_port = _free_port()
    git_port = _free_port()
    obs_srv = uvicorn.Server(uvicorn.Config(create_obs_app(cfg), host="127.0.0.1", port=obs_port, log_level="error"))
    git_srv = uvicorn.Server(uvicorn.Config(create_git_app(cfg), host="127.0.0.1", port=git_port, log_level="error"))
    t_obs = threading.Thread(target=obs_srv.run, daemon=True)
    t_git = threading.Thread(target=git_srv.run, daemon=True)
    t_obs.start()
    t_git.start()

    try:
        for _ in range(50):
            if obs_srv.started and git_srv.started:
                break
            time.sleep(0.1)
        assert obs_srv.started and git_srv.started

        async with app.router.lifespan_context(app):
            api_transport = httpx.ASGITransport(app=app)
            pay_transport = httpx.ASGITransport(app=pay_app)
            async with (
                httpx.AsyncClient(transport=api_transport, base_url="http://testserver") as api_client,
                httpx.AsyncClient(transport=pay_transport, base_url="http://payment-service") as pay_client,
            ):
                # Step 1: Trigger real >10% HTTP 500 spike on payment-service & ingest alert
                for i in range(8):
                    r = await pay_client.post(
                        "/api/v1/invoices/calculate-tax",
                        json={
                            "invoice_id": f"INV-B2C-{i}",
                            "customer_id": "c1",
                            "customer_tier": "B2C",
                            "region": "US-CA",
                            "items": [{"sku": "PRO", "description": "Pro", "unit_price": 100.0, "quantity": 1}],
                        },
                    )
                    assert r.status_code == 200
                for i in range(2):
                    r = await pay_client.post(
                        "/api/v1/invoices/calculate-tax",
                        json={
                            "invoice_id": f"INV-B2B-{i}",
                            "customer_id": "ent-1",
                            "customer_tier": "B2B",
                            "region": "US-CA",
                            "is_tax_exempt": True,
                            "items": [{"sku": "ENT", "description": "Ent", "unit_price": 500.0, "quantity": 1}],
                        },
                    )
                    assert r.status_code == 500

                metrics_snap = (await pay_client.get("/metrics")).json()
                assert metrics_snap["http_500_error_rate_pct"] == 20.0
                assert metrics_snap["slo_breached"] is True

                t0 = time.perf_counter()
                alert_body = json.dumps(
                    {
                        "external_alert_id": f"ALT-QA-{suffix}",
                        "service_name": "payment-service",
                        "metric": "http_500_error_rate_pct",
                        "current_value": 20.0,
                        "threshold": 10.0,
                        "impacted_endpoint": f"/api/v1/invoices/calculate-tax/{suffix}",
                        "correlation_id": f"corr-qa-{suffix}",
                        "summary": "HTTP 500 > 10% on payment-service B2B tax-exempt invoices",
                    }
                ).encode()
                sig = sign_webhook_payload(cfg.resolved_webhook_secret(), int(time.time()), alert_body)
                r_ingest = await api_client.post(
                    "/api/v1/incidents/alerts",
                    headers={"X-AegisOps-Signature": sig, "Content-Type": "application/json"},
                    content=alert_body,
                )
                timings_ms["alert_ingest_ms"] = round((time.perf_counter() - t0) * 1000, 2)
                assert r_ingest.status_code == 201
                inc_id = UUID(r_ingest.json()["incident"]["id"])

                # Steps 2-5: Observability MCP 503 failover -> 6,800-line archive -> sandbox log clustering
                async with httpx.AsyncClient(
                    timeout=30.0,
                    headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"},
                ) as mcp_http:
                    async with streamable_http_client(
                        f"http://127.0.0.1:{obs_port}/mcp", http_client=mcp_http
                    ) as (read, write):
                        async with ClientSession(read, write) as obs_sess:
                            await obs_sess.initialize()
                            r_503 = await obs_sess.call_tool("query_live_metrics", {"service": "payment-service"})
                            assert r_503.is_error is True and "503" in r_503.content[0].text

                            r_arch = await obs_sess.call_tool("get_rotated_log_archive", {"service": "payment-service"})
                            raw_log_text = r_arch.content[0].text
                            log_path = tmp_path / "rotated_6800.log"
                            log_path.write_text(raw_log_text, encoding="utf-8")

                            t_log = time.perf_counter()
                            cluster = cluster_logs_sandboxed(log_path)
                            timings_ms["log_cluster_6800_ms"] = round((time.perf_counter() - t_log) * 1000, 2)
                            assert cluster["total_lines"] == 6800
                            assert any("ZeroDivisionError" in exc for exc, _ in cluster["top_exceptions"])

                    # Step 6: Git MCP blame inspection
                    async with streamable_http_client(
                        f"http://127.0.0.1:{git_port}/mcp", http_client=mcp_http
                    ) as (read, write):
                        async with ClientSession(read, write) as git_sess:
                            await git_sess.initialize()
                            commits_res = await git_sess.call_tool(
                                "git_recent_commits", {"service": "payment-service", "limit": 5}
                            )
                            commits = json.loads(commits_res.content[0].text)["commits"]
                            diff_res = await git_sess.call_tool(
                                "git_commit_diff",
                                {"service": "payment-service", "commit_sha": commits[0]["sha"]},
                            )
                            assert "tax_calculator.py" in diff_res.content[0].text

                # Steps 7-9: Sandbox FAIL->PASS reproduction & candidate verification
                ws = checkout_isolated_workspace(REPO_DIR, tmp_path / "gen_fix")
                tax_py = ws / "src" / "payment_service" / "tax_calculator.py"
                tax_py.write_text(
                    tax_py.read_text(encoding="utf-8").replace(
                        "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
                        "effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0",
                    ),
                    encoding="utf-8",
                )
                patch_diff = generate_clean_unified_diff(ws, target_path="src/")
                repro_code = (
                    "from payment_service import CustomerTier, InvoiceLineItem, InvoiceRequest, calculate_invoice_tax\n\n"
                    "def test_qa_e2e_b2b_tax_exempt():\n"
                    "    req = InvoiceRequest(\n"
                    "        invoice_id='INV-QA-1',\n"
                    "        customer_id='ent-qa',\n"
                    "        customer_tier=CustomerTier.B2B,\n"
                    "        is_tax_exempt=True,\n"
                    "        items=[InvoiceLineItem(sku='ENT', description='Ent', unit_price=500.0, quantity=1)],\n"
                    "    )\n"
                    "    assert calculate_invoice_tax(req).effective_tax_share == 0.0\n"
                )
                t_sb = time.perf_counter()
                verif_res = await SandboxVerifierService(cfg).verify_candidate(
                    REPO_DIR,
                    SandboxVerificationRequest(
                        incident_id=inc_id,
                        incident_ref=f"ALT-QA-{suffix}",
                        service_name="payment-service",
                        patch_diff=patch_diff,
                        repro_test_code=repro_code,
                        persist_to_db=True,
                    ),
                )
                timings_ms["sandbox_verify_ms"] = round((time.perf_counter() - t_sb) * 1000, 2)
                assert verif_res.verified_fail_then_pass is True
                assert verif_res.candidate_id is not None

                # Steps 10-12: Create PENDING human approval -> APPROVER ALLOW
                r_ap_req = await api_client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "patch_candidate_id": str(verif_res.candidate_id),
                        "requested_action": "APPLY_HOTFIX",
                        "expected_patch_sha256": verif_res.patch_sha256,
                        "trueforge_tool_call_id": f"tc-qa-{suffix}",
                    },
                )
                assert r_ap_req.status_code == 201
                ap_id = r_ap_req.json()["id"]

                r_ap_dec = await api_client.post(
                    f"/api/v1/approvals/{ap_id}/decision",
                    headers={"Authorization": f"Bearer {approver_jwt}"},
                    json={"decision": "ALLOW", "reason": "Verified FAIL->PASS proof in QA"},
                )
                assert r_ap_dec.status_code == 200
                approval_token = r_ap_dec.json()["approval_token"]
                assert approval_token

                # Steps 13-14: Execute hotfix via live Git/Deploy MCP with X-AegisOps-Approval-Token -> HEALTHY
                async with httpx.AsyncClient(
                    timeout=30.0,
                    headers={
                        "Authorization": f"Bearer {cfg.resolved_mcp_token()}",
                        "X-AegisOps-Approval-Token": approval_token,
                    },
                ) as approved_mcp_http:
                    async with streamable_http_client(
                        f"http://127.0.0.1:{git_port}/mcp", http_client=approved_mcp_http
                    ) as (read, write):
                        async with ClientSession(read, write) as git_sess:
                            await git_sess.initialize()
                            r_apply = await git_sess.call_tool(
                                "apply_verified_hotfix",
                                {
                                    "service": "payment-service",
                                    "patch_diff": patch_diff,
                                    "repro_test_code": repro_code,
                                    "patch_sha256": verif_res.patch_sha256,
                                    "incident_id": f"ALT-QA-{suffix}",
                                    "verification_summary": f"{verif_res.pytest_counts.passed}/{verif_res.pytest_counts.total} passed",
                                },
                            )
                            assert r_apply.is_error is False, r_apply.content[0].text
                            assert json.loads(r_apply.content[0].text)["post_deploy_health"] == "HEALTHY"

                # Step 15: Persist memory, search memory latency, transition incident & compile final brief
                r_mem_save = await api_client.post(
                    "/api/v1/memory",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "source_incident_id": str(inc_id),
                        "service_name": "payment-service",
                        "exception_type": "ZeroDivisionError",
                        "module_path": "src/payment_service/tax_calculator.py",
                        "function_name": "calculate_invoice_tax",
                        "line_number": 48,
                        "normalized_trace": f"ZeroDivisionError in tax_calculator.py ({suffix})",
                        "root_cause_summary": f"Unguarded zero division on B2B tax-exempt subtotal ({suffix})",
                        "verified_fix_summary": "Guard taxable_subtotal > 0 before division",
                        "resolution_outcome": "HOTFIX_APPLIED",
                    },
                )
                assert r_mem_save.status_code == 201
                fp_id = UUID(r_mem_save.json()["fingerprint_id"])

                t_mem = time.perf_counter()
                r_mem_search = await api_client.get(
                    "/api/v1/memory/search",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                    params={"service": "payment-service", "q": f"taxable_subtotal {suffix}"},
                )
                timings_ms["memory_fts_ms"] = round((time.perf_counter() - t_mem) * 1000, 2)
                assert r_mem_search.status_code == 200 and r_mem_search.json()["cache_hit"] is True

                for st in ("INVESTIGATING", "PATCH_VERIFIED", "REMEDIATED"):
                    await api_client.patch(
                        f"/api/v1/incidents/{inc_id}",
                        headers={"Authorization": f"Bearer {op_jwt}"},
                        json={"status": st, "reason": f"QA step -> {st}"},
                    )

                t_rep = time.perf_counter()
                r_rep = await api_client.get(
                    f"/api/v1/incidents/{inc_id}/report",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                timings_ms["report_compile_ms"] = round((time.perf_counter() - t_rep) * 1000, 2)
                assert r_rep.status_code == 200
                rep = r_rep.json()
                assert rep["estimated_read_seconds"] <= 120
                assert rep["structured_brief"]["approval_decision"]["token_consumed"] is True

        timings_ms["total_e2e_ms"] = round((time.perf_counter() - t_total_start) * 1000, 2)
        print(f"\n[PHASE4_PERF] {json.dumps(timings_ms)}")
    finally:
        obs_srv.should_exit = True
        git_srv.should_exit = True
        t_obs.join(timeout=3)
        t_git.join(timeout=3)
        init_demo_repo(reset=True)
        update_state({"metrics_503_fault": orig_state.get("metrics_503_fault", True)})
        if inc_id is not None:
            db_clean = DatabaseManager(cfg)
            try:
                async with db_clean.engine.begin() as conn:
                    for stmt, params in (
                        ("DELETE FROM aegisops.approval_decisions WHERE approval_request_id IN (SELECT id FROM aegisops.approval_requests WHERE incident_id = :inc)", {"inc": inc_id}),
                        ("DELETE FROM aegisops.incidents WHERE id = :inc", {"inc": inc_id}),
                        ("DELETE FROM aegisops.stack_trace_fingerprints WHERE id = :fp", {"fp": fp_id}),
                    ):
                        if params.get("fp") is None and "fingerprints" in stmt:
                            continue
                        try:
                            await conn.execute(text(stmt), params)
                        except Exception:
                            pass
            finally:
                await db_clean.close()


@pytest.mark.asyncio
async def test_phase4_adversarial_concurrency_expiry_and_resilience() -> None:
    cfg = Settings(aegisops_env="test")
    app = create_app(cfg)
    op_jwt = issue_access_token(cfg, subject_id="qa-adv-op", role=Role.OPERATOR)
    approver_jwt = issue_access_token(cfg, subject_id="qa-adv-ap", role=Role.APPROVER)

    suffix = uuid4().hex[:10]
    inc_id = uuid4()
    exp_req_id = uuid4()
    race_req_id = uuid4()

    db_seed = DatabaseManager(cfg)
    try:
        async with db_seed.session_factory() as session:
            session.add(
                Incident(
                    id=inc_id,
                    external_alert_id=f"ALT-QA-ADV-{suffix}",
                    correlation_id=f"corr-qa-adv-{suffix}",
                    service_name="payment-service",
                    severity=Severity.CRITICAL.value,
                    status="AWAITING_APPROVAL",
                    title=f"Adversarial QA ({suffix})",
                    alert_payload={},
                )
            )
            await session.flush()
            now = datetime.now(timezone.utc)
            session.add(
                ApprovalRequest(
                    id=exp_req_id,
                    incident_id=inc_id,
                    requested_action=RemediationAction.EXECUTE_ROLLBACK.value,
                    trueforge_thread_id="th-exp",
                    trueforge_tool_call_id="tc-exp",
                    status=ApprovalStatus.PENDING.value,
                    target_commit_sha="1234567",
                    expires_at=now - timedelta(seconds=10),
                )
            )
            await session.commit()
    finally:
        await db_seed.close()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Expired approval decision rejected (403) and marked EXPIRED
                r_exp = await client.post(
                    f"/api/v1/approvals/{exp_req_id}/decision",
                    headers={"Authorization": f"Bearer {approver_jwt}"},
                    json={"decision": "ALLOW", "reason": "Late approval"},
                )
                assert r_exp.status_code == 403
                r_exp_get = await client.get(
                    f"/api/v1/approvals/{exp_req_id}",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                )
                assert r_exp_get.json()["status"] == ApprovalStatus.EXPIRED.value

                # 2. Duplicate remediation request blocked while PENDING exists (409)
                r_race = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "requested_action": "EXECUTE_ROLLBACK",
                        "target_commit_sha": "abcdef1",
                        "trueforge_tool_call_id": f"tc-race-{suffix}",
                    },
                )
                assert r_race.status_code == 201
                race_req_id = UUID(r_race.json()["id"])

                r_dup = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "requested_action": "EXECUTE_ROLLBACK",
                        "target_commit_sha": "abcdef1",
                        "trueforge_tool_call_id": f"tc-dup-{suffix}",
                    },
                )
                assert r_dup.status_code == 409

                # 3. Concurrent approval decisions -> exactly ONE 200, ONE 409
                res_a, res_b = await asyncio.gather(
                    client.post(
                        f"/api/v1/approvals/{race_req_id}/decision",
                        headers={"Authorization": f"Bearer {approver_jwt}"},
                        json={"decision": "ALLOW", "reason": "Concurrent 1"},
                    ),
                    client.post(
                        f"/api/v1/approvals/{race_req_id}/decision",
                        headers={"Authorization": f"Bearer {approver_jwt}"},
                        json={"decision": "ALLOW", "reason": "Concurrent 2"},
                    ),
                )
                assert sorted([res_a.status_code, res_b.status_code]) == [200, 409]

                # 4. Resilience: DB disconnection -> /readyz degrades cleanly to 503
                bad_cfg = Settings(
                    aegisops_env="test",
                    database_url="postgresql+asyncpg://bad:bad@127.0.0.1:59999/bad",
                    database_ssl_mode="disable",
                )
                bad_app = create_app(bad_cfg)
                async with bad_app.router.lifespan_context(bad_app):
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=bad_app), base_url="http://testserver"
                    ) as bad_client:
                        r_ready = await bad_client.get("/readyz")
                        assert r_ready.status_code == 503
                        assert r_ready.json()["ready"] is False
                        assert r_ready.json()["database"]["status"] == "unreachable"
    finally:
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                for stmt, params in (
                    ("DELETE FROM aegisops.approval_decisions WHERE approval_request_id IN (:r1, :r2)", {"r1": exp_req_id, "r2": race_req_id}),
                    ("DELETE FROM aegisops.incidents WHERE id = :inc", {"inc": inc_id}),
                ):
                    try:
                        await conn.execute(text(stmt), params)
                    except Exception:
                        pass
        finally:
            await db_clean.close()
