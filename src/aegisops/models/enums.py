"""Domain status and classification enums for AegisOps ORM and Pydantic schemas."""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class IncidentStatus(StrEnum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    PATCH_VERIFIED = "PATCH_VERIFIED"
    REMEDIATED = "REMEDIATED"
    ROLLED_BACK = "ROLLED_BACK"
    ESCALATED = "ESCALATED"
    CLOSED = "CLOSED"


class RunStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    PAUSED_APPROVAL = "PAUSED_APPROVAL"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class TelemetryStatus(StrEnum):
    LIVE = "LIVE"
    DEGRADED_503_FAILOVER = "DEGRADED_503_FAILOVER"


class StepType(StrEnum):
    MEMORY_LOOKUP = "MEMORY_LOOKUP"
    METRIC_QUERY = "METRIC_QUERY"
    LOG_ARCHIVE = "LOG_ARCHIVE"
    SANDBOX_CLONE = "SANDBOX_CLONE"
    REPRO_FAIL = "REPRO_FAIL"
    PATCH_PASS = "PATCH_PASS"
    APPROVAL_GATE = "APPROVAL_GATE"
    DEPLOY = "DEPLOY"
    ROLLBACK = "ROLLBACK"
    HEALTH_PROBE = "HEALTH_PROBE"
    BRIEF = "BRIEF"


class StepStatus(StrEnum):
    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    PAUSED = "PAUSED"


class PatchStatus(StrEnum):
    DRAFT = "DRAFT"
    VERIFIED_FAIL_THEN_PASS = "VERIFIED_FAIL_THEN_PASS"
    REJECTED_FAILED_TESTS = "REJECTED_FAILED_TESTS"
    APPROVED = "APPROVED"
    APPLIED = "APPLIED"
    SUPERSEDED = "SUPERSEDED"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    SUPERSEDED = "SUPERSEDED"


class ApprovalDecisionType(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class RemediationAction(StrEnum):
    APPLY_HOTFIX = "APPLY_HOTFIX"
    EXECUTE_ROLLBACK = "EXECUTE_ROLLBACK"


class ExecutionStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    ABORTED = "ABORTED"


class HealthStatus(StrEnum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    DOWN = "DOWN"


class ResolutionOutcome(StrEnum):
    HOTFIX_APPLIED = "HOTFIX_APPLIED"
    ROLLED_BACK = "ROLLED_BACK"
    ESCALATED = "ESCALATED"


class ActorType(StrEnum):
    SYSTEM = "SYSTEM"
    AGENT = "AGENT"
    OPERATOR = "OPERATOR"
    WEBHOOK = "WEBHOOK"
    MCP = "MCP"
