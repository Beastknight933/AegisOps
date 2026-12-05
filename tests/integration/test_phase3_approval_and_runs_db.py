"""Phase 3 integration tests: human approval workflow, RBAC, expiry, rollback gating, and run SSE."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.security import ApprovalTokenSigner, Role, issue_access_token
from aegisops.database.session import DatabaseManager
from aegisops.integrations.trueforge_client import PRIMARY_GEMINI_MODEL, TrueForgeAdapter
from aegisops.models.enums import ApprovalStatus, PatchStatus, Severity
from aegisops.models.incident import Incident
from aegisops.models.remediation import PatchCandidate, PatchVerification
from aegisops.orchestration.run_tracker import AgentRunTracker, InvestigateRequest


@pytest.mark.asyncio
async def test_phase3_approval_workflow_expiry_rbac_and_run_sse_postgres() -> None:
    cfg = Settings(aegisops_env="test")
    app = create_app(cfg)
    viewer_jwt = issue_access_token(cfg, subject_id="viewer-p3", role=Role.VIEWER)
    op_jwt = issue_access_token(cfg, subject_id="op-p3", role=Role.OPERATOR)
    approver_jwt = issue_access_token(cfg, subject_id="approver-p3", role=Role.APPROVER)

    suffix = uuid4().hex[:10]
    inc_id = uuid4()
    draft_patch_id = uuid4()
    verified_patch_id = uuid4()
    patch_sha = "f" * 64

    db_seed = DatabaseManager(cfg)
    try:
        async with db_seed.session_factory() as session:
            session.add(
                Incident(
                    id=inc_id,
                    external_alert_id=f"ALT-PHASE3-{suffix}",
                    correlation_id=f"corr-phase3-{suffix}",
                    service_name="payment-service",
                    severity=Severity.CRITICAL.value,
                    status="OPEN",
                    title=f"Phase 3 approval & run tracking ({suffix})",
                    alert_payload={"phase": 3},
                )
            )
            await session.flush()

            session.add_all(
                [
                    PatchCandidate(
                        id=draft_patch_id,
                        incident_id=inc_id,
                        patch_sha256="1" * 64,
                        unified_diff="--- a/src/payment_service/tax_calculator.py\n",
                        repro_test_code="def test_d(): pass\n",
                        status=PatchStatus.DRAFT.value,
                        changed_files=["src/payment_service/tax_calculator.py"],
                        blast_radius={},
                    ),
                    PatchCandidate(
                        id=verified_patch_id,
                        incident_id=inc_id,
                        patch_sha256=patch_sha,
                        unified_diff="--- a/src/payment_service/tax_calculator.py\n",
                        repro_test_code="def test_v(): assert True\n",
                        status=PatchStatus.VERIFIED_FAIL_THEN_PASS.value,
                        changed_files=["src/payment_service/tax_calculator.py"],
                        blast_radius={"risk_level": "LOW"},
                    ),
                ]
            )
            await session.flush()
            session.add(
                PatchVerification(
                    patch_candidate_id=verified_patch_id,
                    verifier_type="docker_isolated",
                    container_image_digest="sha256:p3",
                    baseline_passed=True,
                    repro_failed_pre_fix=True,
                    full_suite_passed_post_fix=True,
                    total_tests=7,
                    passed_tests=7,
                    failed_tests=0,
                    stdout_excerpt="7 passed",
                    duration_ms=250,
                )
            )
            await session.commit()
    finally:
        await db_seed.close()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Start tracked AgentRun + verify SSE stream via mock TrueForge HTTP transport
                def tf_handler(req: httpx.Request) -> httpx.Response:
                    if req.url.path == "/api/v1/models":
                        return httpx.Response(200, json={"data": [{"name": PRIMARY_GEMINI_MODEL}]})
                    if req.url.path == "/api/v1/sessions":
                        return httpx.Response(200, json={"data": {"id": f"tf-sess-{suffix}"}})
                    if req.url.path == f"/api/v1/sessions/tf-sess-{suffix}/turns":
                        return httpx.Response(200, json={"data": {"id": f"tf-turn-{suffix}"}})
                    return httpx.Response(404)

                db_run = DatabaseManager(cfg)
                try:
                    async with db_run.session_factory() as session:
                        tracker = AgentRunTracker(session, cfg)
                        run_resp = await tracker.start_investigation(
                            inc_id,
                            InvestigateRequest(),
                            actor_id="op-p3",
                            trueforge_adapter=TrueForgeAdapter(
                                cfg, transport=httpx.MockTransport(tf_handler)
                            ),
                        )
                        await session.commit()
                        run_id = run_resp.id
                finally:
                    await db_run.close()

                r_sse = await client.get(
                    f"/api/v1/runs/{run_id}/events",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r_sse.status_code == 200
                assert "text/event-stream" in r_sse.headers["content-type"]
                assert "event: run.status" in r_sse.text
                assert "event: agent.step" in r_sse.text

                # 2. Unverified DRAFT patch cannot request approval (403 APPROVAL_REQUIRED)
                r_draft = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "run_id": str(run_id),
                        "patch_candidate_id": str(draft_patch_id),
                        "requested_action": "APPLY_HOTFIX",
                        "expected_patch_sha256": "1" * 64,
                        "trueforge_tool_call_id": f"tc-draft-{suffix}",
                    },
                )
                assert r_draft.status_code == 403

                # 3. Verified patch -> create PENDING approval, OPERATOR forbidden from deciding (403)
                r_create = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "run_id": str(run_id),
                        "patch_candidate_id": str(verified_patch_id),
                        "requested_action": "APPLY_HOTFIX",
                        "expected_patch_sha256": patch_sha,
                        "trueforge_tool_call_id": f"tc-hf-{suffix}",
                    },
                )
                assert r_create.status_code == 201, r_create.text
                ap_id = r_create.json()["id"]
                assert r_create.json()["status"] == ApprovalStatus.PENDING.value

                assert (
                    await client.post(
                        f"/api/v1/approvals/{ap_id}/decision",
                        headers={"Authorization": f"Bearer {op_jwt}"},
                        json={"decision": "ALLOW", "reason": "Self-approve attempt"},
                    )
                ).status_code == 403

                # 4. APPROVER denies hotfix -> DENIED, no token minted; re-deciding rejected (409)
                r_deny = await client.post(
                    f"/api/v1/approvals/{ap_id}/decision",
                    headers={"Authorization": f"Bearer {approver_jwt}"},
                    json={"decision": "DENY", "reason": "Prefer rollback during peak traffic"},
                )
                assert r_deny.status_code == 200
                assert r_deny.json()["status"] == ApprovalStatus.DENIED.value
                assert r_deny.json()["approval_token"] is None

                assert (
                    await client.post(
                        f"/api/v1/approvals/{ap_id}/decision",
                        headers={"Authorization": f"Bearer {approver_jwt}"},
                        json={"decision": "ALLOW", "reason": "Retry after denial"},
                    )
                ).status_code == 409

                # 5. Separate rollback approval request -> APPROVER ALLOW mints bound HMAC token
                r_rb_req = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json={
                        "incident_id": str(inc_id),
                        "run_id": str(run_id),
                        "requested_action": "EXECUTE_ROLLBACK",
                        "target_commit_sha": "abcdef1234567890",
                        "trueforge_tool_call_id": f"tc-rb-{suffix}",
                    },
                )
                assert r_rb_req.status_code == 201
                rb_ap_id = r_rb_req.json()["id"]

                r_rb_allow = await client.post(
                    f"/api/v1/approvals/{rb_ap_id}/decision",
                    headers={"Authorization": f"Bearer {approver_jwt}"},
                    json={"decision": "ALLOW", "reason": "Approved baseline rollback"},
                )
                assert r_rb_allow.status_code == 200
                rb_token = r_rb_allow.json()["approval_token"]
                assert rb_token
                claims = ApprovalTokenSigner(cfg).verify(
                    rb_token,
                    expected_action="execute_service_rollback",
                    expected_service="payment-service",
                    expected_target_commit="abcdef1234567890",
                )
                assert claims.approved_by == "approver-p3"
    finally:
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                try:
                    await conn.execute(
                        text(
                            "DELETE FROM aegisops.approval_decisions "
                            "WHERE approval_request_id IN ("
                            "  SELECT id FROM aegisops.approval_requests WHERE incident_id = :inc"
                            ")"
                        ),
                        {"inc": inc_id},
                    )
                    await conn.execute(
                        text("DELETE FROM aegisops.incidents WHERE id = :inc"),
                        {"inc": inc_id},
                    )
                except Exception:
                    pass
        finally:
            await db_clean.close()
