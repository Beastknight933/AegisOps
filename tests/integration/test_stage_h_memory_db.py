"""Stage H Supabase PostgreSQL integration tests: FTS search, recurrence, and test evidence."""

from __future__ import annotations

from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import text

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.core.security import Role, issue_access_token
from aegisops.database.session import DatabaseManager
from aegisops.memory.service import IncidentMemoryService
from aegisops.models.enums import PatchStatus, Severity
from aegisops.models.incident import Incident
from aegisops.models.remediation import PatchCandidate, PatchVerification


@pytest.mark.asyncio
async def test_incident_memory_recurrence_fts_and_verification_evidence_postgres() -> None:
    cfg = Settings(aegisops_env="test")
    app = create_app(cfg)
    viewer_jwt = issue_access_token(cfg, subject_id="viewer-h", role=Role.VIEWER)
    op_jwt = issue_access_token(cfg, subject_id="op-h", role=Role.OPERATOR)

    suffix = uuid4().hex[:10]
    inc_1_id = uuid4()
    inc_2_id = uuid4()
    fp_id_to_delete: UUID | None = None

    db_seed = DatabaseManager(cfg)
    try:
        async with db_seed.session_factory() as session:
            session.add_all(
                [
                    Incident(
                        id=inc_1_id,
                        external_alert_id=f"ALT-STAGEH-{suffix}-1",
                        correlation_id=f"corr-stageh-{suffix}-1",
                        service_name="payment-service",
                        severity=Severity.CRITICAL.value,
                        status="REMEDIATED",
                        title=f"Stage H First B2B ZeroDivisionError ({suffix})",
                        alert_payload={"stage": "H"},
                    ),
                    Incident(
                        id=inc_2_id,
                        external_alert_id=f"ALT-STAGEH-{suffix}-2",
                        correlation_id=f"corr-stageh-{suffix}-2",
                        service_name="payment-service",
                        severity=Severity.CRITICAL.value,
                        status="OPEN",
                        title=f"Stage H Recurring B2B ZeroDivisionError ({suffix})",
                        alert_payload={"stage": "H"},
                    ),
                ]
            )
            await session.flush()

            cand = PatchCandidate(
                incident_id=inc_1_id,
                patch_sha256="c" * 64,
                unified_diff="--- a/src/payment_service/tax_calculator.py\n+++ b/src/payment_service/tax_calculator.py\n",
                repro_test_code="def test_repro(): assert True\n",
                status=PatchStatus.VERIFIED_FAIL_THEN_PASS.value,
                changed_files=["src/payment_service/tax_calculator.py"],
                blast_radius={"risk_level": "LOW"},
            )
            session.add(cand)
            await session.flush()

            session.add(
                PatchVerification(
                    patch_candidate_id=cand.id,
                    verifier_type="docker_isolated",
                    container_image_digest="sha256:stageh-verifier",
                    baseline_passed=True,
                    repro_failed_pre_fix=True,
                    full_suite_passed_post_fix=True,
                    total_tests=7,
                    passed_tests=7,
                    failed_tests=0,
                    stdout_excerpt="7 passed in 0.42s",
                    duration_ms=420,
                )
            )
            await session.commit()
    finally:
        await db_seed.close()

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Auth & RBAC enforcement
                assert (
                    await client.get("/api/v1/memory/search", params={"service": "payment-service"})
                ).status_code == 401

                trace = (
                    'File "src/payment_service/invoice_api.py", line 29, in handle_calculate_tax\n'
                    'File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\n'
                    f'ZeroDivisionError: division by zero ({suffix})'
                )
                save_body = {
                    "source_incident_id": str(inc_1_id),
                    "service_name": "payment-service",
                    "exception_type": "ZeroDivisionError",
                    "module_path": "src/payment_service/tax_calculator.py",
                    "function_name": "calculate_invoice_tax",
                    "line_number": 48,
                    "normalized_trace": trace,
                    "root_cause_summary": f"Unguarded zero divisor taxable_subtotal on B2B tax-exempt invoices ({suffix})",
                    "verified_fix_summary": "Return effective_tax_share=0.0 when taxable_subtotal <= 0.0",
                    "resolution_outcome": "HOTFIX_APPLIED",
                    "tags": ["ZeroDivisionError", "b2b", f"h-{suffix}"],
                    "confidence_score": 0.97,
                }
                assert (
                    await client.post(
                        "/api/v1/memory",
                        headers={"Authorization": f"Bearer {viewer_jwt}"},
                        json=save_body,
                    )
                ).status_code == 403

                # 2. Save memory via HTTP API -> linked to PatchVerification evidence
                r_save = await client.post(
                    "/api/v1/memory",
                    headers={"Authorization": f"Bearer {op_jwt}"},
                    json=save_body,
                )
                assert r_save.status_code == 201, r_save.text
                d_save = r_save.json()
                assert d_save["created"] is True
                assert d_save["occurrence_count"] == 1
                assert d_save["has_verification_evidence"] is True
                fp_sha = d_save["fingerprint_sha256"]
                fp_id_to_delete = UUID(d_save["fingerprint_id"])

                # 3. Record recurrence on incident 2 sharing normalized stack trace
                db_occ = DatabaseManager(cfg)
                try:
                    async with db_occ.session_factory() as session:
                        occ_summary = await IncidentMemoryService(session).record_occurrence(
                            source_incident_id=inc_2_id,
                            service_name="payment-service",
                            exception_type="ZeroDivisionError",
                            module_path="src/payment_service/tax_calculator.py",
                            function_name="calculate_invoice_tax",
                            line_number=48,
                            raw_trace=trace,
                        )
                        await session.commit()
                        assert occ_summary.occurrence_count == 2
                finally:
                    await db_occ.close()

                # 4. PostgreSQL FTS search via API returns match + test verification evidence + advisory flags
                r_search = await client.get(
                    "/api/v1/memory/search",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                    params={
                        "service": "payment-service",
                        "q": f"taxable_subtotal exempt invoice {suffix}",
                        "exception_type": "ZeroDivisionError",
                    },
                )
                assert r_search.status_code == 200, r_search.text
                d_search = r_search.json()
                assert d_search["cache_hit"] is True
                assert d_search["advisory_only"] is True
                assert d_search["auto_deploy_authorized"] is False
                match = d_search["matches"][0]
                assert match["occurrence_count"] == 2
                assert match["advisory_only"] is True
                assert match["auto_deploy_authorized"] is False
                assert match["verification_evidence"] is not None
                assert match["verification_evidence"]["passed_tests"] == 7
                assert match["verification_evidence"]["repro_failed_pre_fix"] is True
                assert match["verification_evidence"]["full_suite_passed_post_fix"] is True

                # 5. Fingerprint recurrence endpoint lists both incidents and test verification
                r_rec = await client.get(
                    f"/api/v1/memory/fingerprints/{fp_sha}",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r_rec.status_code == 200, r_rec.text
                d_rec = r_rec.json()
                assert d_rec["fingerprint"]["occurrence_count"] == 2
                assert set(d_rec["linked_incident_ids"]) == {str(inc_1_id), str(inc_2_id)}
                assert d_rec["advisory_only"] is True
                assert d_rec["auto_deploy_authorized"] is False
                assert len(d_rec["memory_entries"]) == 1

                # Missing fingerprint -> 404
                r_404 = await client.get(
                    "/api/v1/memory/fingerprints/" + ("0" * 64),
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                )
                assert r_404.status_code == 404
    finally:
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                try:
                    await conn.execute(
                        text("DELETE FROM aegisops.incidents WHERE id IN (:i1, :i2)"),
                        {"i1": inc_1_id, "i2": inc_2_id},
                    )
                    if fp_id_to_delete is not None:
                        await conn.execute(
                            text("DELETE FROM aegisops.stack_trace_fingerprints WHERE id = :fp"),
                            {"fp": fp_id_to_delete},
                        )
                except Exception:
                    pass
        finally:
            await db_clean.close()
