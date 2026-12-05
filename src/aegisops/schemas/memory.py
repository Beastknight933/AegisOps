"""Pydantic v2 contracts for stack-trace fingerprinting, recurrence, and incident memory."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from aegisops.models.enums import ResolutionOutcome


class MemoryVerificationEvidence(BaseModel):
    """Test verification results linked from sandbox verification (advisory evidence only)."""

    model_config = ConfigDict(extra="forbid")

    patch_candidate_id: UUID
    patch_sha256: str
    verifier_type: str
    baseline_passed: bool
    repro_failed_pre_fix: bool
    full_suite_passed_post_fix: bool
    passed_tests: int
    total_tests: int
    failed_tests: int
    verified_at: datetime


class MemorySaveInput(BaseModel):
    """Validated payload for persisting an incident root cause & verified fix."""

    model_config = ConfigDict(extra="forbid")

    source_incident_id: UUID
    service_name: str = Field(..., min_length=3, max_length=64)
    exception_type: str = Field(..., min_length=1, max_length=128)
    module_path: str = Field(..., min_length=1, max_length=256)
    function_name: str = Field(..., min_length=1, max_length=128)
    line_number: int = Field(..., ge=0)
    normalized_trace: str = Field(..., min_length=1, max_length=8000)
    root_cause_summary: str = Field(..., min_length=5, max_length=2000)
    verified_fix_summary: str = Field(..., min_length=5, max_length=2000)
    resolution_outcome: ResolutionOutcome = ResolutionOutcome.HOTFIX_APPLIED
    tags: list[str] = Field(default_factory=list, max_length=25)
    confidence_score: float = Field(default=0.85, ge=0.0, le=1.0)


class MemoryMatchItem(BaseModel):
    """Single historical incident match retrieved from PostgreSQL memory."""

    model_config = ConfigDict(extra="forbid")

    memory_id: UUID
    fingerprint_id: UUID
    fingerprint_sha256: str
    source_incident_id: UUID
    service_name: str
    exception_type: str
    module_path: str
    function_name: str
    line_number: int
    occurrence_count: int
    root_cause_summary: str
    verified_fix_summary: str
    resolution_outcome: ResolutionOutcome
    tags: list[str]
    confidence_score: float
    relevance_score: float
    verification_evidence: MemoryVerificationEvidence | None = None
    advisory_only: Literal[True] = True
    auto_deploy_authorized: Literal[False] = False
    created_at: datetime


class MemorySearchResponse(BaseModel):
    """Advisory cross-run memory search response (never deployment authorization)."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    query: str
    cache_hit: bool
    matches: list[MemoryMatchItem]
    advisory_only: Literal[True] = True
    auto_deploy_authorized: Literal[False] = False
    advisory_notice: str = (
        "Historical incident memory accelerates investigation ONLY; "
        "every candidate patch still requires sandbox FAIL->PASS verification and human approval."
    )


class MemorySaveResponse(BaseModel):
    """Confirmation of persisted fingerprint + memory record."""

    model_config = ConfigDict(extra="forbid")

    memory_id: UUID
    fingerprint_id: UUID
    fingerprint_sha256: str
    occurrence_count: int
    created: bool
    has_verification_evidence: bool = False


class FingerprintSummary(BaseModel):
    """Normalized stack-trace fingerprint metadata and recurrence count."""

    model_config = ConfigDict(extra="forbid")

    fingerprint_id: UUID
    fingerprint_sha256: str
    service_name: str
    exception_type: str
    module_path: str
    function_name: str
    line_number: int
    occurrence_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    advisory_only: Literal[True] = True


class IncidentRecurrenceResponse(BaseModel):
    """Full cross-run recurrence view for a stack trace fingerprint."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: FingerprintSummary
    linked_incident_ids: list[UUID]
    memory_entries: list[MemoryMatchItem]
    advisory_only: Literal[True] = True
    auto_deploy_authorized: Literal[False] = False
    advisory_notice: str = (
        "Historical recurrence and test verification evidence never bypasses fresh sandbox verification or human approval."
    )
