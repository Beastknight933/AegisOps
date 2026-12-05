"""Stage I unit tests: 12-section report schema, redaction, and sub-2-minute read estimation."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from aegisops.core.logging import redact_sensitive_text
from aegisops.reporting.brief_compiler import estimate_read_seconds
from aegisops.schemas.report import (
    IncidentReportResponse,
    ReportApprovalSummary,
    ReportBlameCommit,
    ReportIncidentMetadata,
    ReportMemoryMatch,
    ReportPatchReference,
    ReportRemediationOutcome,
    ReportServiceHealth,
    ReportStackTraceEvidence,
    ReportTestResults,
    ReportTimelineEntry,
    StructuredIncidentBrief,
)


def test_secret_redaction_strips_bearer_raw_jwt_dsn_and_api_keys() -> None:
    raw = (
        "auth=Bearer my-secret-bearer-token-123 "
        "raw=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcC0xIiwicm9sZSI6ImFkbWluIn0.signature12345 "
        "dsn=postgresql+asyncpg://postgres:MyStrongDbPass99@aws-1-ap-south-1.pooler.supabase.com:5432/postgres "
        "gemini=AIzaSyDummyKey1234567890"
    )
    redacted = redact_sensitive_text(raw)
    assert "my-secret-bearer-token-123" not in redacted
    assert "signature12345" not in redacted
    assert "MyStrongDbPass99" not in redacted
    assert "AIzaSyDummyKey1234567890" not in redacted
    assert "[REDACTED]" in redacted
    assert "[REDACTED_JWT]" in redacted
    assert "[REDACTED_KEY]" in redacted


def test_estimate_read_seconds_is_bounded_within_2_minutes() -> None:
    assert estimate_read_seconds("short report") >= 5
    assert estimate_read_seconds("word " * 200) == 60
    assert estimate_read_seconds("word " * 2000) == 120


def test_structured_brief_and_report_response_cover_all_12_sections() -> None:
    now = datetime.now(timezone.utc)
    inc_id = uuid4()
    brief = StructuredIncidentBrief(
        incident_metadata=ReportIncidentMetadata(
            incident_id=inc_id,
            external_alert_id="ALT-PAY-500-0302",
            correlation_id="corr-b2b-001",
            service_name="payment-service",
            severity="CRITICAL",
            status="REMEDIATED",
            title="HTTP 500 > 10% on B2B tax-exempt invoices",
            detected_at=now,
            resolved_at=now,
            duration_seconds=45,
        ),
        timeline=[
            ReportTimelineEntry(
                occurred_at=now,
                event_type="ALERT_INGESTED",
                actor_type="WEBHOOK",
                actor_id="hmac-webhook",
                summary="HTTP 500 error rate reached 14.8%",
            )
        ],
        root_cause="Unguarded division by taxable_subtotal when B2B invoice is tax-exempt",
        blame_commit=ReportBlameCommit(
            commit_sha="a" * 40,
            short_sha="aaaaaaa",
            author_name="Dev",
            commit_message="feat: add effective tax share calculation",
            is_baseline_good=False,
            committed_at=now,
        ),
        stack_trace_evidence=ReportStackTraceEvidence(
            fingerprint_id=uuid4(),
            fingerprint_sha256="b" * 64,
            exception_type="ZeroDivisionError",
            module_path="src/payment_service/tax_calculator.py",
            function_name="calculate_invoice_tax",
            line_number=48,
            occurrence_count=2,
            normalized_trace_excerpt="ZeroDivisionError at tax_calculator.py",
        ),
        investigation_summary="Telemetry=DEGRADED_503_FAILOVER; 5 steps executed.",
        patch_diff_reference=ReportPatchReference(
            patch_candidate_id=uuid4(),
            patch_sha256="c" * 64,
            status="VERIFIED_FAIL_THEN_PASS",
            changed_files=["src/payment_service/tax_calculator.py"],
            unified_diff_excerpt="- round(tax_amount / taxable_subtotal, 4)",
        ),
        test_results=ReportTestResults(
            verifier_type="docker_isolated",
            baseline_passed=True,
            repro_failed_pre_fix=True,
            full_suite_passed_post_fix=True,
            passed_tests=7,
            total_tests=7,
            failed_tests=0,
            duration_ms=410,
            stdout_excerpt="7 passed in 0.41s",
        ),
        approval_decision=ReportApprovalSummary(
            approval_request_id=uuid4(),
            requested_action="APPLY_HOTFIX",
            request_status="APPROVED",
            decision="ALLOW",
            operator_id="sre-lead",
            operator_role="APPROVER",
            reason="Verified FAIL->PASS proof",
            token_consumed=True,
            decided_at=now,
        ),
        remediation_outcome=ReportRemediationOutcome(
            execution_id=uuid4(),
            action_type="APPLY_HOTFIX",
            status="SUCCEEDED",
            target_commit_sha=None,
            resulting_commit_sha="d" * 40,
            executed_at=now,
        ),
        final_service_health=ReportServiceHealth(
            status="HEALTHY",
            error_rate_pct=0.0,
            head_commit_sha="d" * 40,
            checked_at=now,
        ),
        historical_memory_matches=[
            ReportMemoryMatch(
                memory_id=uuid4(),
                source_incident_id=uuid4(),
                fingerprint_sha256="b" * 64,
                occurrence_count=2,
                root_cause_summary="Prior tax-exempt ZeroDivisionError",
                verified_fix_summary="Guard taxable_subtotal > 0",
                resolution_outcome="HOTFIX_APPLIED",
            )
        ],
    )
    resp = IncidentReportResponse(
        id=uuid4(),
        incident_id=inc_id,
        brief_version="1.0",
        structured_brief=brief,
        markdown_body="## Brief",
        estimated_read_seconds=35,
        generated_at=now,
    )
    assert resp.estimated_read_seconds <= 120
    assert len(StructuredIncidentBrief.model_fields) == 12
    assert resp.structured_brief.historical_memory_matches[0].advisory_only is True
