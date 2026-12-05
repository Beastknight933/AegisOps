"""Stage I Supabase PostgreSQL integration tests for full 12-part SRE incident reporting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.security import Role, issue_access_token
from aegisops.database.session import DatabaseManager
from aegisops.models.agent_run import AgentRun, AgentStep
from aegisops.models.enums import (
    ActorType,
    ApprovalDecisionType,
    ApprovalStatus,
    ExecutionStatus,
    HealthStatus,
    PatchStatus,
    RemediationAction,
    ResolutionOutcome,
    RunStatus,
    Severity,
    StepStatus,
    StepType,
    TelemetryStatus,
)
from aegisops.models.incident import Incident, IncidentEvent
from aegisops.models.memory import IncidentMemory, StackTraceFingerprint
from aegisops.models.observability import ServiceHealthCheck
from aegisops.models.remediation import (
    ApprovalDecision,
    ApprovalRequest,
    GitCommit,
    PatchCandidate,
    PatchVerification,
    RemediationExecution,
)


@pytest.mark.asyncio
async def test_incident_brief_compiler_all_12_sections_and_redaction_postgres() -> None:
    cfg = Settings(aegisops_env="test")
    app = create_app(cfg)
    viewer_jwt = issue_access_token(cfg, subject_id="viewer-i", role=Role.VIEWER)
    op_jwt = issue_access_token(cfg, subject_id="op-i", role=Role.OPERATOR)

    suffix = uuid4().hex[:10]
    inc_id = uuid4()
    fp_id = uuid4()
    commit_id = uuid4()
    run_id = uuid4()
    patch_id = uuid4()
    req_id = uuid4()
    health_id = uuid4()
    now = datetime.now(timezone.utc)

    db_seed = DatabaseManager(cfg)
    try:
        async with db_seed.session_factory() as session:
            session.add(
                GitCommit(
                    id=commit_id,
                    service_name="payment-service",
                    commit_sha=f"{suffix}{'0' * 30}",
                    short_sha=suffix[:7],
                    author_name="Alice Engineer",
                    author_email="alice@aegisops.local",
                    commit_message="feat(tax): add effective tax share division",
                    is_baseline_good=False,
                    changed_files=["src/payment_service/tax_calculator.py"],
                    committed_at=now - timedelta(hours=2),
                )
            )
            session.add(
                StackTraceFingerprint(
                    id=fp_id,
                    fingerprint_sha256=f"{suffix}{'a' * 54}",
                    service_name="payment-service",
                    exception_type="ZeroDivisionError",
                    module_path="src/payment_service/tax_calculator.py",
                    function_name="calculate_invoice_tax",
                    line_number=48,
                    normalized_trace="payment-service|ZeroDivisionError|tax_calculator.py",
                    occurrence_count=3,
                    first_seen_at=now - timedelta(days=1),
                    last_seen_at=now,
                )
            )
            await session.flush()

            session.add(
                Incident(
                    id=inc_id,
                    external_alert_id=f"ALT-STAGEI-{suffix}",
                    correlation_id=f"corr-stagei-{suffix}",
                    service_name="payment-service",
                    severity=Severity.CRITICAL.value,
                    status="REMEDIATED",
                    title=f"B2B 500 spike (Bearer stagei-secret-token-leak) ({suffix})",
                    fingerprint_id=fp_id,
                    suspect_commit_id=commit_id,
                    alert_payload={"http_500_error_rate_pct": 14.8},
                    detected_at=now - timedelta(minutes=2),
                    resolved_at=now,
                )
            )
            await session.flush()

            session.add_all(
                [
                    IncidentEvent(
                        incident_id=inc_id,
                        correlation_id=f"corr-stagei-{suffix}",
                        event_type="ALERT_INGESTED",
                        actor_type=ActorType.WEBHOOK.value,
                        actor_id="prometheus",
                        payload={"summary": "postgresql+asyncpg://u:SuperSecretDbPw99@host/db error 14.8%"},
                    ),
                    IncidentEvent(
                        incident_id=inc_id,
                        correlation_id=f"corr-stagei-{suffix}",
                        event_type="STATUS_TRANSITION",
                        actor_type=ActorType.SYSTEM.value,
                        actor_id="orchestrator",
                        payload={
                            "from_status": "OPEN",
                            "to_status": "REMEDIATED",
                            "reason": "Verified hotfix applied",
                        },
                    ),
                ]
            )

            session.add(
                AgentRun(
                    id=run_id,
                    incident_id=inc_id,
                    model_name="google-gemini/gemini-2-5-flash",
                    status=RunStatus.COMPLETED.value,
                    telemetry_status=TelemetryStatus.DEGRADED_503_FAILOVER.value,
                    attempt_count=1,
                    memory_hit=True,
                )
            )
            await session.flush()
            session.add_all(
                [
                    AgentStep(
                        run_id=run_id,
                        step_seq=1,
                        step_type=StepType.MEMORY_LOOKUP.value,
                        tool_name="search_incident_memory",
                        status=StepStatus.SUCCEEDED.value,
                    ),
                    AgentStep(
                        run_id=run_id,
                        step_seq=2,
                        step_type=StepType.LOG_ARCHIVE.value,
                        tool_name="get_rotated_log_archive",
                        status=StepStatus.SUCCEEDED.value,
                    ),
                ]
            )

            session.add(
                PatchCandidate(
                    id=patch_id,
                    incident_id=inc_id,
                    run_id=run_id,
                    base_commit_id=commit_id,
                    patch_sha256="e" * 64,
                    unified_diff="--- a/src/payment_service/tax_calculator.py\n+++ b/src/payment_service/tax_calculator.py\n+if taxable_subtotal > 0\n",
                    repro_test_code="def test_repro(): assert True\n",
                    status=PatchStatus.VERIFIED_FAIL_THEN_PASS.value,
                    changed_files=["src/payment_service/tax_calculator.py"],
                    blast_radius={"risk_level": "LOW"},
                )
            )
            await session.flush()

            session.add(
                PatchVerification(
                    patch_candidate_id=patch_id,
                    verifier_type="docker_isolated",
                    container_image_digest="sha256:stagei",
                    baseline_passed=True,
                    repro_failed_pre_fix=True,
                    full_suite_passed_post_fix=True,
                    total_tests=7,
                    passed_tests=7,
                    failed_tests=0,
                    stdout_excerpt="7 passed in 0.31s",
                    duration_ms=310,
                )
            )

            session.add(
                ApprovalRequest(
                    id=req_id,
                    incident_id=inc_id,
                    run_id=run_id,
                    patch_candidate_id=patch_id,
                    requested_action=RemediationAction.APPLY_HOTFIX.value,
                    trueforge_thread_id=f"tf-i-{suffix}",
                    trueforge_tool_call_id=f"tc-i-{suffix}",
                    status=ApprovalStatus.APPROVED.value,
                    expected_patch_sha256="e" * 64,
                    expires_at=now + timedelta(minutes=15),
                )
            )
            await session.flush()

            session.add(
                ApprovalDecision(
                    approval_request_id=req_id,
                    decision=ApprovalDecisionType.ALLOW.value,
                    operator_id="sre-approver-i",
                    operator_role="APPROVER",
                    reason="Approved after 7/7 pytest verification",
                    token_jti=f"jti-i-{suffix}",
                    token_consumed=True,
                    token_consumed_at=now,
                )
            )

            session.add(
                ServiceHealthCheck(
                    id=health_id,
                    incident_id=inc_id,
                    service_name="payment-service",
                    status=HealthStatus.HEALTHY.value,
                    error_rate_pct=0.0,
                    head_commit_sha="f" * 40,
                    probes={"b2b_tax_exempt": {"status": 200}},
                )
            )
            await session.flush()

            session.add(
                RemediationExecution(
                    incident_id=inc_id,
                    approval_request_id=req_id,
                    post_health_check_id=health_id,
                    action_type=RemediationAction.APPLY_HOTFIX.value,
                    resulting_commit_sha="f" * 40,
                    status=ExecutionStatus.SUCCEEDED.value,
                    execution_result={"ok": True},
                )
            )

            session.add(
                IncidentMemory(
                    fingerprint_id=fp_id,
                    source_incident_id=inc_id,
                    service_name="payment-service",
                    root_cause_summary="Unguarded zero divisor taxable_subtotal on tax-exempt B2B order",
                    verified_fix_summary="Guard taxable_subtotal > 0 and return 0.0 effective_tax_share",
                    resolution_outcome=ResolutionOutcome.HOTFIX_APPLIED.value,
                    tags=["zerodivisionerror", "b2b"],
                    confidence_score=0.98,
                )
            )
            await session.commit()
    finally:
        await db_seed.close()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # Unauthenticated rejected (401)
                assert (await client.get(f"/api/v1/incidents/{inc_id}/report")).status_code == 401

                # First GET compiles & persists all 12 sections from Supabase state
                r1 = await client.get(
                    f"/api/v1/incidents/{inc_id}/report",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r1.status_code == 200, r1.text
                rep = r1.json()
                assert rep["reused_cached"] is False
                assert 1 <= rep["estimated_read_seconds"] <= 120
                brief = rep["structured_brief"]

                # All 12 required report sections populated accurately
                assert brief["incident_metadata"]["external_alert_id"] == f"ALT-STAGEI-{suffix}"
                assert len(brief["timeline"]) == 2
                assert "taxable_subtotal" in brief["root_cause"]
                assert brief["blame_commit"]["author_name"] == "Alice Engineer"
                assert brief["stack_trace_evidence"]["exception_type"] == "ZeroDivisionError"
                assert "DEGRADED_503_FAILOVER" in brief["investigation_summary"]
                assert brief["patch_diff_reference"]["patch_sha256"] == "e" * 64
                assert brief["test_results"]["passed_tests"] == 7
                assert brief["approval_decision"]["decision"] == "ALLOW"
                assert brief["remediation_outcome"]["status"] == "SUCCEEDED"
                assert brief["final_service_health"]["status"] == "HEALTHY"
                assert len(brief["historical_memory_matches"]) >= 1
                assert brief["historical_memory_matches"][0]["advisory_only"] is True

                # Secret redaction enforced across both JSON brief and Markdown
                serialized = r1.text
                assert "stagei-secret-token-leak" not in serialized
                assert "SuperSecretDbPw99" not in serialized
                assert "[REDACTED]" in rep["markdown_body"]
                assert "[REDACTED]" in brief["timeline"][0]["summary"]

                # Second GET returns cached brief cleanly
                r2 = await client.get(
                    f"/api/v1/incidents/{inc_id}/report",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r2.status_code == 200
                assert r2.json()["reused_cached"] is True

                # Regenerate POST enforces RBAC (VIEWER 403, OPERATOR 201)
                assert (
                    await client.post(
                        f"/api/v1/incidents/{inc_id}/report",
                        headers={"Authorization": f"Bearer {viewer_jwt}"},
                    )
                ).status_code == 403
                r_regen = await client.post(
                    f"/api/v1/incidents/{inc_id}/report?regenerate=true",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                )
                assert r_regen.status_code == 201, r_regen.text
                assert r_regen.json()["reused_cached"] is False

                # Missing incident -> 404
                assert (
                    await client.get(
                        f"/api/v1/incidents/{uuid4()}/report",
                        headers={"Authorization": f"Bearer {viewer_jwt}"},
                    )
                ).status_code == 404
    finally:
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                for stmt, params in (
                    ("DELETE FROM aegisops.remediation_executions WHERE incident_id = :inc", {"inc": inc_id}),
                    ("DELETE FROM aegisops.approval_decisions WHERE approval_request_id = :req", {"req": req_id}),
                    ("DELETE FROM aegisops.service_health_checks WHERE incident_id = :inc", {"inc": inc_id}),
                    ("DELETE FROM aegisops.incidents WHERE id = :inc", {"inc": inc_id}),
                    ("DELETE FROM aegisops.stack_trace_fingerprints WHERE id = :fp", {"fp": fp_id}),
                    ("DELETE FROM aegisops.git_commits WHERE id = :cid", {"cid": commit_id}),
                ):
                    try:
                        await conn.execute(text(stmt), params)
                    except Exception:
                        pass
        finally:
            await db_clean.close()
