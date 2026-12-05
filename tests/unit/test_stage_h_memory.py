"""Stage H unit tests: memory advisory-only invariants, trace normalization, and verification schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from pydantic import ValidationError
import pytest

from aegisops.memory.service import StackTraceNormalizer
from aegisops.models.enums import ResolutionOutcome
from aegisops.schemas.memory import (
    FingerprintSummary,
    IncidentRecurrenceResponse,
    MemoryMatchItem,
    MemorySearchResponse,
    MemoryVerificationEvidence,
)


def test_memory_schemas_strictly_enforce_advisory_only_never_auto_authorize() -> None:
    now = datetime.now(timezone.utc)
    verif = MemoryVerificationEvidence(
        patch_candidate_id=uuid4(),
        patch_sha256="a" * 64,
        verifier_type="docker_isolated",
        baseline_passed=True,
        repro_failed_pre_fix=True,
        full_suite_passed_post_fix=True,
        passed_tests=7,
        total_tests=7,
        failed_tests=0,
        verified_at=now,
    )
    match = MemoryMatchItem(
        memory_id=uuid4(),
        fingerprint_id=uuid4(),
        fingerprint_sha256="b" * 64,
        source_incident_id=uuid4(),
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        line_number=48,
        occurrence_count=3,
        root_cause_summary="Unguarded division by taxable_subtotal",
        verified_fix_summary="Guard taxable_subtotal > 0",
        resolution_outcome=ResolutionOutcome.HOTFIX_APPLIED,
        tags=["b2b", "zerodivisionerror"],
        confidence_score=0.95,
        relevance_score=0.92,
        verification_evidence=verif,
        created_at=now,
    )
    assert match.advisory_only is True
    assert match.auto_deploy_authorized is False

    # Even explicit overrides attempting auto-deploy approval must fail Pydantic validation
    with pytest.raises(ValidationError):
        MemoryMatchItem(
            **{**match.model_dump(), "auto_deploy_authorized": True}  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        MemoryMatchItem(
            **{**match.model_dump(), "advisory_only": False}  # type: ignore[arg-type]
        )

    search_resp = MemorySearchResponse(
        service_name="payment-service",
        query="ZeroDivisionError",
        cache_hit=True,
        matches=[match],
    )
    assert search_resp.advisory_only is True
    assert search_resp.auto_deploy_authorized is False
    assert "human approval" in search_resp.advisory_notice.lower()

    fp = FingerprintSummary(
        fingerprint_id=match.fingerprint_id,
        fingerprint_sha256=match.fingerprint_sha256,
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        line_number=48,
        occurrence_count=3,
        first_seen_at=now,
        last_seen_at=now,
    )
    rec = IncidentRecurrenceResponse(
        fingerprint=fp,
        linked_incident_ids=[match.source_incident_id],
        memory_entries=[match],
    )
    assert rec.advisory_only is True
    assert rec.auto_deploy_authorized is False


def test_trace_normalizer_masks_volatile_tokens() -> None:
    s1, n1 = StackTraceNormalizer.fingerprint_sha256(
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        raw_trace='File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\nINV-001 corr-abc 0x7ff01',
    )
    s2, n2 = StackTraceNormalizer.fingerprint_sha256(
        service_name="payment-service",
        exception_type="ZeroDivisionError",
        module_path="src/payment_service/tax_calculator.py",
        function_name="calculate_invoice_tax",
        raw_trace='File "src/payment_service/tax_calculator.py", line 82, in calculate_invoice_tax\nINV-999 corr-xyz 0x1234abcd',
    )
    assert s1 == s2
    assert n1 == n2
