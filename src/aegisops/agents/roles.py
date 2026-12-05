"""Explicit role contracts and TrueForge AgentSpec builders for AegisOps.

Note on TrueForge v0.188.0 SDK inspection:
  `AgentSpec` exposes `config.dynamic_sub_agents = {"enabled": true}` (dynamic runtime
  delegation via TrueForge's `create_sub_agent` tool) rather than a static declarative
  sub-agent array. These Pydantic contracts define the explicit I/O boundaries and
  delegation prompts for all three logical roles.
"""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class OrchestratorInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    external_alert_id: str
    correlation_id: str
    service_name: str
    severity: str
    alert_summary: str


class ForensicsInvestigatorInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_name: str
    incident_id: str
    correlation_id: str
    advisory_memory_hint: str | None = None


class ForensicsInvestigatorOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: str
    telemetry_status: Literal["LIVE", "DEGRADED_503_FAILOVER", "UNAVAILABLE"]
    top_exception: str
    failing_location: str
    impacted_endpoint: str
    sample_correlation_ids: list[str]
    blame_commit_sha: str
    blame_author: str
    root_cause_hypothesis: str


class SandboxVerifierInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_name: str
    incident_id: str
    failing_location: str
    top_exception: str
    blame_commit_sha: str


class SandboxVerifierOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: str
    patch_diff: str
    patch_sha256: str
    repro_test_path: str
    repro_test_code: str
    baseline_passed: bool
    repro_failed_pre_fix: bool
    full_suite_passed_post_fix: bool
    passed_tests: int
    total_tests: int
    rollback_target_sha: str
    changed_files: list[str]


class OrchestratorOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID
    run_id: UUID
    status: str
    telemetry_status: str
    memory_hit: bool
    approval_request_id: UUID | None = None
    remediation_outcome: str | None = None
    final_health_status: str | None = None
    report_id: UUID | None = None


def build_forensics_delegation_prompt(payload: ForensicsInvestigatorInput) -> str:
    """Generate structured delegation instructions for TrueForge `create_sub_agent`."""
    hint = payload.advisory_memory_hint or "None"
    return (
        f"Sub-agent Role: forensics-investigator\n"
        f"Target Service: {payload.service_name} | Incident: {payload.incident_id} | Correlation: {payload.correlation_id}\n"
        f"Advisory Memory Hint: {hint}\n"
        "Follow skills/log-forensics/SKILL.md:\n"
        "1) Call observability-mcp:query_live_metrics. On HTTP 503, fail over immediately to get_log_archive_info & get_rotated_log_archive.\n"
        "2) Summarize offloaded logs in sandbox (<400 tokens) via cluster_logs.py.\n"
        "3) Call git-deploy-mcp:git_recent_commits & git_commit_diff to isolate blame SHA.\n"
        "Return compact JSON matching ForensicsInvestigatorOutput."
    )


def build_sandbox_verifier_delegation_prompt(payload: SandboxVerifierInput) -> str:
    """Generate structured delegation instructions for TrueForge `create_sub_agent`."""
    return (
        f"Sub-agent Role: sandbox-patch-verifier\n"
        f"Target Service: {payload.service_name} | Incident: {payload.incident_id}\n"
        f"Failing Location: {payload.failing_location} ({payload.top_exception}) | Blame SHA: {payload.blame_commit_sha}\n"
        "Follow skills/sandbox-repro/SKILL.md:\n"
        "1) Unpack repository bundle cleanly via export_repo_bundle.\n"
        "2) Prove repro test FAILS pre-fix, patch minimally, prove full pytest PASS (max 3 attempts).\n"
        "3) Return clean git diff, repro_test_code, patch_sha256, and rollback_target_sha matching SandboxVerifierOutput."
    )


def build_orchestrator_manifest(
    *,
    model_manifest: dict[str, Any],
    sandbox_enabled: bool,
    memory_enabled: bool,
    attach_skills: bool,
    sandbox_env_name: str | None = None,
) -> dict[str, Any]:
    """Construct verified TrueForge v0.188.0 `AgentSpec` manifest for `aegisops-sre`."""
    manifest: dict[str, Any] = {
        "model": model_manifest,
        "instructions": (
            "You are AegisOps, an Autonomous SRE Incident Response & Verified Remediation Orchestrator.\n"
            "1. Recall advisory historical signatures first via search_incident_memory / memory_search (never skip verification/approval).\n"
            "2. Spawn `forensics-investigator` via create_sub_agent following log-forensics/SKILL.md (503 failover -> sandbox log clustering -> git blame).\n"
            "3. Spawn `sandbox-patch-verifier` via create_sub_agent following sandbox-repro/SKILL.md (FAIL -> fix -> PASS, max 3 retries).\n"
            "4. Call compute_blast_radius, present diff + test proof, and invoke apply_verified_hotfix (pauses for mandatory human approval).\n"
            "5. If hotfix is denied, NEVER auto-mutate; propose execute_service_rollback to rollback_target_sha for a separate human approval.\n"
            "6. Probe get_service_health, persist verified signature via save_incident_memory, and emit the <2-minute brief."
        ),
        "mcp_servers": [
            {
                "name": "observability-mcp",
                "enable_tools": ["@all"],
                "preload": False,
            },
            {
                "name": "git-deploy-mcp",
                "enable_tools": ["@all"],
                "require_approval_for_tools": [
                    "apply_verified_hotfix",
                    "execute_service_rollback",
                ],
                "preload": False,
            },
        ],
        "config": {
            "sandbox": (
                {
                    "enabled": True,
                    **({"environment_name": sandbox_env_name} if sandbox_env_name else {}),
                    "file_downloads": True,
                }
                if sandbox_enabled
                else {"enabled": False}
            ),
            "memory": {"enabled": memory_enabled},
            "dynamic_sub_agents": {"enabled": True},
            "generative_ui": {"enabled": True},
            "ask_user_questions": {"enabled": True},
            "context_management": {
                "compaction": {"enabled": True},
                "large_tool_response": {"enabled": sandbox_enabled},
            },
            "iteration_limit": 80,
        },
    }
    if attach_skills:
        manifest["skills"] = [
            {"name": "log-forensics"},
            {"name": "sandbox-repro"},
            {"name": "incident-brief"},
        ]
    return manifest
