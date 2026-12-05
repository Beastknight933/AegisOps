"""Pydantic v2 contracts for structured + Markdown sub-2-minute SRE incident reports."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ReportIncidentMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    external_alert_id: str
    correlation_id: str
    service_name: str
    severity: str
    status: str
    title: str
    detected_at: datetime
    resolved_at: datetime | None = None
    duration_seconds: int | None = None


class ReportTimelineEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    occurred_at: datetime
    event_type: str
    actor_type: str
    actor_id: str
    summary: str


class ReportBlameCommit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    commit_sha: str | None = None
    short_sha: str | None = None
    author_name: str | None = None
    commit_message: str | None = None
    is_baseline_good: bool | None = None
    committed_at: datetime | None = None


class ReportStackTraceEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint_id: UUID | None = None
    fingerprint_sha256: str | None = None
    exception_type: str | None = None
    module_path: str | None = None
    function_name: str | None = None
    line_number: int | None = None
    occurrence_count: int | None = None
    normalized_trace_excerpt: str | None = None


class ReportPatchReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    patch_candidate_id: UUID | None = None
    patch_sha256: str | None = None
    status: str | None = None
    changed_files: list[str] = Field(default_factory=list)
    unified_diff_excerpt: str | None = None


class ReportTestResults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verifier_type: str | None = None
    container_image_digest: str | None = None
    baseline_passed: bool | None = None
    repro_failed_pre_fix: bool | None = None
    full_suite_passed_post_fix: bool | None = None
    passed_tests: int | None = None
    total_tests: int | None = None
    failed_tests: int | None = None
    duration_ms: int | None = None
    stdout_excerpt: str | None = None


class ReportApprovalSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_request_id: UUID | None = None
    requested_action: str | None = None
    request_status: str | None = None
    decision: str | None = None
    operator_id: str | None = None
    operator_role: str | None = None
    reason: str | None = None
    token_consumed: bool | None = None
    decided_at: datetime | None = None


class ReportRemediationOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_id: UUID | None = None
    action_type: str | None = None
    status: str | None = None
    target_commit_sha: str | None = None
    resulting_commit_sha: str | None = None
    executed_at: datetime | None = None


class ReportServiceHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str | None = None
    error_rate_pct: float | None = None
    head_commit_sha: str | None = None
    checked_at: datetime | None = None


class ReportMemoryMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    memory_id: UUID
    source_incident_id: UUID
    fingerprint_sha256: str
    occurrence_count: int
    root_cause_summary: str
    verified_fix_summary: str
    resolution_outcome: str
    advisory_only: Literal[True] = True


class StructuredIncidentBrief(BaseModel):
    """Complete structured SRE incident report contract covering all Stage I sections."""

    model_config = ConfigDict(extra="forbid")

    incident_metadata: ReportIncidentMetadata
    timeline: list[ReportTimelineEntry]
    root_cause: str
    blame_commit: ReportBlameCommit | None = None
    stack_trace_evidence: ReportStackTraceEvidence | None = None
    investigation_summary: str
    patch_diff_reference: ReportPatchReference | None = None
    test_results: ReportTestResults | None = None
    approval_decision: ReportApprovalSummary | None = None
    remediation_outcome: ReportRemediationOutcome | None = None
    final_service_health: ReportServiceHealth | None = None
    historical_memory_matches: list[ReportMemoryMatch] = Field(default_factory=list)


class IncidentReportResponse(BaseModel):
    """API response wrapping persisted structured + Markdown incident brief."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    incident_id: UUID
    run_id: UUID | None = None
    brief_version: str
    structured_brief: StructuredIncidentBrief
    markdown_body: str
    estimated_read_seconds: int = Field(..., ge=1, le=120)
    generated_at: datetime
    reused_cached: bool = False
