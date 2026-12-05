"""Stage G integration test: isolated FAIL->PASS sandbox verification & Supabase DB persistence."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from aegisops.core.config import Settings
from aegisops.database.session import DatabaseManager
from aegisops.models.enums import PatchStatus, Severity
from aegisops.models.incident import Incident
from aegisops.models.remediation import PatchCandidate, PatchVerification
from aegisops.sandbox.runner import (
    SandboxVerifierService,
    checkout_isolated_workspace,
    generate_clean_unified_diff,
)
from aegisops.schemas.sandbox import SandboxVerificationRequest
from mcp_servers.common import REPO_DIR, probe_payment_service
from scripts.init_demo_repo import init_demo_repo


@pytest.mark.asyncio
async def test_sandbox_verifier_fail_then_pass_and_supabase_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGISOPS_SECRET_CANARY", "do-not-leak-into-sandbox")
    init_demo_repo(reset=True)

    cfg = Settings(
        aegisops_env="test",
        aegisops_runtime_dir=tmp_path / "runtime",
    )
    suffix = uuid4().hex[:10]
    inc_id = uuid4()

    db = DatabaseManager(cfg)
    try:
        async with db.session_factory() as session:
            session.add(
                Incident(
                    id=inc_id,
                    external_alert_id=f"ALT-STAGEG-{suffix}",
                    correlation_id=f"corr-stageg-{suffix}",
                    service_name="payment-service",
                    severity=Severity.CRITICAL.value,
                    status="INVESTIGATING",
                    title=f"Stage G Sandbox verification ({suffix})",
                    alert_payload={"stage": "G"},
                )
            )
            await session.commit()
    finally:
        await db.close()

    try:
        # Build clean valid patch & broken patch in isolated checkouts
        ws_good = checkout_isolated_workspace(REPO_DIR, tmp_path / "gen_good")
        tax_good = ws_good / "src" / "payment_service" / "tax_calculator.py"
        orig = tax_good.read_text(encoding="utf-8")
        tax_good.write_text(
            orig.replace(
                "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
                "effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0",
            ),
            encoding="utf-8",
        )
        valid_diff = generate_clean_unified_diff(ws_good, target_path="src/")

        ws_bad = checkout_isolated_workspace(REPO_DIR, tmp_path / "gen_bad")
        tax_bad = ws_bad / "src" / "payment_service" / "tax_calculator.py"
        tax_bad.write_text(
            orig.replace(
                "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
                "raise RuntimeError('always fails')",
            ),
            encoding="utf-8",
        )
        broken_diff = generate_clean_unified_diff(ws_bad, target_path="src/")

        valid_repro = (
            "from payment_service import CustomerTier, InvoiceLineItem, InvoiceRequest, calculate_invoice_tax\n\n"
            "def test_b2b_tax_exempt_repro_stage_g():\n"
            "    req = InvoiceRequest(\n"
            "        invoice_id='INV-G-1',\n"
            "        customer_id='ent-g',\n"
            "        customer_tier=CustomerTier.B2B,\n"
            "        is_tax_exempt=True,\n"
            "        tax_exempt_cert_id='EX-G',\n"
            "        items=[InvoiceLineItem(sku='ENT', description='Ent', unit_price=500.0, quantity=1)],\n"
            "    )\n"
            "    res = calculate_invoice_tax(req)\n"
            "    assert res.effective_tax_share == 0.0\n"
        )

        verifier = SandboxVerifierService(cfg)

        # 1. Valid FAIL->PASS verification + Supabase DB persistence
        res_ok = await verifier.verify_candidate(
            REPO_DIR,
            SandboxVerificationRequest(
                incident_id=inc_id,
                incident_ref=f"ALT-STAGEG-{suffix}",
                service_name="payment-service",
                patch_diff=valid_diff,
                repro_test_code=valid_repro,
                persist_to_db=True,
            ),
        )
        assert res_ok.baseline_passed is True
        assert res_ok.repro_failed_pre_fix is True
        assert res_ok.full_suite_passed_post_fix is True
        assert res_ok.verified_fail_then_pass is True
        assert res_ok.pytest_counts.passed >= 7
        assert res_ok.pytest_counts.failed == 0
        assert res_ok.candidate_id is not None
        assert res_ok.verification_id is not None
        assert Path(res_ok.artifact_files["manifest.json"]).exists()

        # 2. Trivial repro that passes BEFORE patch must be marked rejected
        res_trivial = await verifier.verify_candidate(
            REPO_DIR,
            SandboxVerificationRequest(
                incident_id=inc_id,
                incident_ref=f"ALT-STAGEG-{suffix}-TRIVIAL",
                service_name="payment-service",
                patch_diff=valid_diff,
                repro_test_code="def test_trivial():\n    assert 2 + 2 == 4\n",
                persist_to_db=True,
            ),
        )
        assert res_trivial.repro_failed_pre_fix is False
        assert res_trivial.verified_fail_then_pass is False

        # 3. Broken diff must fail post-fix full suite and mark rejected
        res_bad = await verifier.verify_candidate(
            REPO_DIR,
            SandboxVerificationRequest(
                incident_id=inc_id,
                incident_ref=f"ALT-STAGEG-{suffix}-BAD",
                service_name="payment-service",
                patch_diff=broken_diff,
                repro_test_code=valid_repro,
                persist_to_db=True,
            ),
        )
        assert res_bad.repro_failed_pre_fix is True
        assert res_bad.full_suite_passed_post_fix is False
        assert res_bad.verified_fail_then_pass is False

        # Verify persisted Supabase DB records accurately reflect verdicts
        db_check = DatabaseManager(cfg)
        try:
            async with db_check.session_factory() as session:
                cand_ok = await session.scalar(
                    select(PatchCandidate).where(PatchCandidate.id == res_ok.candidate_id)
                )
                assert cand_ok is not None
                assert cand_ok.status == PatchStatus.VERIFIED_FAIL_THEN_PASS.value

                verif_ok = await session.scalar(
                    select(PatchVerification).where(PatchVerification.id == res_ok.verification_id)
                )
                assert verif_ok is not None
                assert verif_ok.repro_failed_pre_fix is True
                assert verif_ok.full_suite_passed_post_fix is True
                assert verif_ok.failed_tests == 0

                cand_triv = await session.scalar(
                    select(PatchCandidate).where(PatchCandidate.id == res_trivial.candidate_id)
                )
                assert cand_triv is not None
                assert cand_triv.status == PatchStatus.REJECTED_FAILED_TESTS.value
        finally:
            await db_check.close()

        # Verify isolated probe still accurately reports DEGRADED on broken REPO_DIR
        health = probe_payment_service(REPO_DIR)
        assert health["status"] == "DEGRADED"
    finally:
        init_demo_repo(reset=True)
        db_clean = DatabaseManager(cfg)
        try:
            async with db_clean.engine.begin() as conn:
                try:
                    await conn.execute(
                        text("DELETE FROM aegisops.incidents WHERE id = :id"),
                        {"id": inc_id},
                    )
                except Exception:
                    pass
        finally:
            await db_clean.close()
