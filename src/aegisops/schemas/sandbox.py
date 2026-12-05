"""Pydantic v2 schemas for isolated Stage G sandbox verification and artifacts."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class PytestCounts(BaseModel):
    """Structured test execution counts parsed from pytest output."""

    model_config = ConfigDict(extra="forbid")

    total: int = Field(default=0, ge=0)
    passed: int = Field(default=0, ge=0)
    failed: int = Field(default=0, ge=0)
    errors: int = Field(default=0, ge=0)
    skipped: int = Field(default=0, ge=0)


class SandboxVerificationRequest(BaseModel):
    """Input contract for Stage G FAIL->PASS candidate patch verification."""

    model_config = ConfigDict(extra="forbid")

    incident_id: UUID | None = None
    incident_ref: str = Field(default="ALT-PAY-500-0302", min_length=1, max_length=64)
    service_name: str = Field(default="payment-service", min_length=3, max_length=64)
    patch_diff: str = Field(..., min_length=1, max_length=128_000)
    repro_test_code: str = Field(..., min_length=1, max_length=64_000)
    allowed_prefixes: tuple[str, ...] = ("src/payment_service/",)
    persist_to_db: bool = True


class ArtifactManifest(BaseModel):
    """Inventory of persisted verification evidence files for an incident patch."""

    model_config = ConfigDict(extra="forbid")

    incident_ref: str
    service_name: str
    patch_sha256: str
    verifier_type: str
    container_image_digest: str
    verified_at: datetime
    files: dict[str, str]


class SandboxVerificationResult(BaseModel):
    """Observed FAIL->PASS verification outcome produced by Stage G sandbox runner."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: UUID | None = None
    verification_id: UUID | None = None
    verifier_type: Literal["docker_isolated", "isolated_subprocess"]
    container_image_digest: str
    service_name: str
    patch_sha256: str
    normalized_diff: str
    changed_files: list[str]
    repro_test_path: str
    baseline_passed: bool
    repro_failed_pre_fix: bool
    full_suite_passed_post_fix: bool
    verified_fail_then_pass: bool
    pytest_counts: PytestCounts
    stdout_excerpt: str
    duration_ms: int = Field(..., ge=0)
    artifact_dir: str
    artifact_files: dict[str, str]
