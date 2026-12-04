"""Git & Deployment Remediation MCP Server (Streamable HTTP on port 8793)."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from mcp_servers.common import (  # noqa: E402
    REPO_DIR,
    append_deployment_record,
    compute_patch_sha256,
    ensure_runtime_initialized,
    normalize_patch_text,
    probe_payment_service,
    read_state,
    run_git,
    validate_commit_sha,
    validate_service_name,
)
from scripts.init_demo_repo import init_demo_repo  # noqa: E402

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

mcp = MCPServer(
    name="git-deploy-mcp",
    instructions=(
        "Git forensics, sandbox bundle export, blast-radius computation, and "
        "human-gated production hotfix/rollback deployment MCP server for AegisOps."
    ),
)


def _run_pytest(repo_dir: Path) -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    output = f"{proc.stdout}\n{proc.stderr}".strip()
    return proc.returncode == 0, output


def _parse_unified_diff_stats(patch_diff: str) -> dict[str, Any]:
    files: list[str] = []
    added = 0
    removed = 0
    for line in normalize_patch_text(patch_diff).splitlines():
        if line.startswith("+++ "):
            path_part = line[4:].strip()
            if path_part.startswith("b/"):
                path_part = path_part[2:]
            if path_part != "/dev/null" and path_part not in files:
                files.append(path_part)
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1

    impacted_endpoints: list[str] = []
    for fpath in files:
        if "tax_calculator" in fpath or "invoice_api" in fpath or "models" in fpath:
            if "/api/v1/invoices/calculate-tax" not in impacted_endpoints:
                impacted_endpoints.append("/api/v1/invoices/calculate-tax")
    if not impacted_endpoints:
        impacted_endpoints = ["/api/v1/invoices/calculate-tax"]

    risk_level = "LOW" if len(files) <= 2 and (added + removed) <= 40 else "MEDIUM"
    return {
        "changed_files": files,
        "lines_added": added,
        "lines_removed": removed,
        "affected_endpoints": impacted_endpoints,
        "risk_level": risk_level,
    }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def git_recent_commits(service: str = "payment-service", limit: int = 10) -> str:
    """Return recent git commits on the target service repository."""
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    bounded = max(1, min(limit, 30))
    proc = run_git(
        REPO_DIR,
        "log",
        f"-n{bounded}",
        "--pretty=format:%H|%h|%an|%ae|%aI|%s",
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.strip()}")
    commits = []
    for line in proc.stdout.splitlines():
        parts = line.split("|", 5)
        if len(parts) == 6:
            commits.append(
                {
                    "sha": parts[0],
                    "short_sha": parts[1],
                    "author": parts[2],
                    "email": parts[3],
                    "date": parts[4],
                    "message": parts[5],
                }
            )
    return json.dumps({"service": clean, "commits": commits}, indent=2)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def git_commit_diff(service: str = "payment-service", commit_sha: str = "HEAD") -> str:
    """Return full commit metadata and unified diff for a commit SHA."""
    validate_service_name(service)
    clean_sha = validate_commit_sha(commit_sha)
    ensure_runtime_initialized()
    proc = run_git(REPO_DIR, "show", "--stat", "--patch", clean_sha)
    if proc.returncode != 0:
        raise ValueError(f"Unable to inspect commit {clean_sha}: {proc.stderr.strip()}")
    return proc.stdout


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def export_repo_bundle(service: str = "payment-service") -> str:
    """Export the target service repository (including .git history) as a base64 tar.gz bundle.

    Allows TrueForge sandbox scripts (Code Mode) to unpack an isolated copy of the repository
    into /tmp/payment-service without requiring host filesystem access.
    """
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    head_sha = run_git(REPO_DIR, "rev-parse", "HEAD").stdout.strip()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(REPO_DIR, arcname="payment-service")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return json.dumps(
        {
            "service": clean,
            "head_sha": head_sha,
            "format": "tar.gz+base64",
            "archive_name": "payment-service",
            "payload_base64": encoded,
        }
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def compute_blast_radius(
    service: str = "payment-service",
    patch_diff: str = "",
    rollback_target_sha: str | None = None,
) -> str:
    """Compute deterministic blast radius, rollback SHA, and canonical patch_sha256 before approval."""
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    state = read_state()
    stats = _parse_unified_diff_stats(patch_diff)
    patch_sha = compute_patch_sha256(patch_diff)
    rollback_sha = rollback_target_sha or state.get("good_baseline_sha", "HEAD~1")
    head_sha = run_git(REPO_DIR, "rev-parse", "--short", "HEAD").stdout.strip()
    return json.dumps(
        {
            "service": clean,
            "current_head_sha": head_sha,
            "rollback_target_sha": rollback_sha,
            "patch_sha256": patch_sha,
            "estimated_traffic_impacted_pct": 14.8,
            "tenant_scope": "B2B tax-exempt invoices",
            **stats,
        },
        indent=2,
    )


@mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
def apply_verified_hotfix(
    service: str,
    patch_diff: str,
    repro_test_code: str,
    patch_sha256: str,
    incident_id: str,
    verification_summary: str,
) -> str:
    """Apply a sandbox-verified hotfix diff and reproduction test to production after human approval.

    Performs an atomic pre-apply verification gate in an isolated git worktree:
      1. Verifies patch_sha256 matches the normalized patch_diff.
      2. Applies patch + repro test in a fresh temporary clone.
      3. Runs full pytest suite and blocks deployment if any test fails.
      4. Commits verified hotfix + repro test to production main and probes health.
    """
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    normalized_patch = normalize_patch_text(patch_diff)
    if not normalized_patch:
        raise ValueError("patch_diff cannot be empty")
    actual_sha = compute_patch_sha256(normalized_patch)
    if actual_sha != patch_sha256.strip().lower():
        raise ValueError(
            f"Patch integrity mismatch: expected sha256={patch_sha256}, got {actual_sha}. "
            "Recompute patch_sha256 via compute_blast_radius before requesting approval."
        )

    with tempfile.TemporaryDirectory(prefix="aegisops_stage_") as tmp:
        stage_repo = Path(tmp) / "payment-service"
        clone_proc = subprocess.run(
            ["git", "clone", str(REPO_DIR), str(stage_repo)],
            capture_output=True,
            text=True,
            check=False,
        )
        if clone_proc.returncode != 0:
            raise RuntimeError(f"Staging clone failed: {clone_proc.stderr.strip()}")

        patch_file = Path(tmp) / "hotfix.patch"
        patch_file.write_text(normalized_patch, encoding="utf-8")
        apply_proc = run_git(stage_repo, "apply", "--whitespace=nowarn", str(patch_file))
        if apply_proc.returncode != 0:
            raise ValueError(f"git apply failed on staging repo: {apply_proc.stderr.strip()}")

        repro_rel = Path("tests") / "test_repro_incident.py"
        if repro_test_code.strip():
            # Avoid duplicate test definitions if patch_diff already created/modified the repro test.
            repro_dest = stage_repo / repro_rel
            if not repro_dest.exists():
                repro_dest.write_text(repro_test_code.rstrip() + "\n", encoding="utf-8")

        tests_ok, pytest_output = _run_pytest(stage_repo)
        if not tests_ok:
            raise RuntimeError(
                f"Atomic pre-apply pytest gate FAILED; production untouched.\n{pytest_output}"
            )

        # Apply identically to production repo now that staging passed 100%.
        prod_apply = run_git(REPO_DIR, "apply", "--whitespace=nowarn", str(patch_file))
        if prod_apply.returncode != 0:
            raise RuntimeError(f"Production git apply failed: {prod_apply.stderr.strip()}")

        if repro_test_code.strip():
            prod_repro = REPO_DIR / repro_rel
            if not prod_repro.exists():
                prod_repro.write_text(repro_test_code.rstrip() + "\n", encoding="utf-8")

        run_git(REPO_DIR, "add", ".")
        commit_msg = f"fix(b2b): verified hotfix for {incident_id}"
        commit_proc = run_git(REPO_DIR, "commit", "-m", commit_msg)
        if commit_proc.returncode != 0:
            raise RuntimeError(f"git commit failed: {commit_proc.stderr.strip()}")

    new_sha = run_git(REPO_DIR, "rev-parse", "HEAD").stdout.strip()
    health = probe_payment_service(REPO_DIR)
    record = {
        "action": "apply_verified_hotfix",
        "incident_id": incident_id,
        "commit_sha": new_sha,
        "patch_sha256": actual_sha,
        "verification_summary": verification_summary,
        "applied_at": datetime.now(timezone.utc).isoformat(),
        "post_deploy_status": health["status"],
    }
    append_deployment_record(record)
    return json.dumps(
        {
            "ok": True,
            "service": clean,
            "action": "apply_verified_hotfix",
            "new_commit_sha": new_sha,
            "patch_sha256": actual_sha,
            "pytest_passed": True,
            "pytest_summary": pytest_output.splitlines()[-1] if pytest_output else "passed",
            "post_deploy_health": health["status"],
        },
        indent=2,
    )


@mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
def execute_service_rollback(
    service: str,
    target_commit: str,
    reason: str,
    incident_id: str = "ALT-PAY-500-0302",
) -> str:
    """Roll back the production service repository to a verified prior commit after human approval."""
    clean = validate_service_name(service)
    clean_target = validate_commit_sha(target_commit)
    ensure_runtime_initialized()

    verify_proc = run_git(REPO_DIR, "rev-parse", "--verify", f"{clean_target}^{{commit}}")
    if verify_proc.returncode != 0:
        raise ValueError(f"Target commit {clean_target!r} does not exist")
    resolved_sha = verify_proc.stdout.strip()

    with tempfile.TemporaryDirectory(prefix="aegisops_rollback_") as tmp:
        stage_repo = Path(tmp) / "payment-service"
        subprocess.run(
            ["git", "clone", str(REPO_DIR), str(stage_repo)],
            capture_output=True,
            text=True,
            check=True,
        )
        run_git(stage_repo, "reset", "--hard", resolved_sha)
        tests_ok, pytest_output = _run_pytest(stage_repo)
        if not tests_ok:
            raise RuntimeError(f"Rollback target {resolved_sha} failed pytest:\n{pytest_output}")

    reset_proc = run_git(REPO_DIR, "reset", "--hard", resolved_sha)
    if reset_proc.returncode != 0:
        raise RuntimeError(f"Rollback reset failed: {reset_proc.stderr.strip()}")

    health = probe_payment_service(REPO_DIR)
    record = {
        "action": "execute_service_rollback",
        "incident_id": incident_id,
        "target_commit": resolved_sha,
        "reason": reason,
        "applied_at": datetime.now(timezone.utc).isoformat(),
        "post_deploy_status": health["status"],
    }
    append_deployment_record(record)
    return json.dumps(
        {
            "ok": True,
            "service": clean,
            "action": "execute_service_rollback",
            "rolled_back_to": resolved_sha,
            "reason": reason,
            "pytest_passed": True,
            "post_deploy_health": health["status"],
        },
        indent=2,
    )


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "server": "git-deploy-mcp"})


@mcp.custom_route("/api/commits", methods=["GET"])
async def api_commits(_request: Request) -> JSONResponse:
    return JSONResponse(json.loads(git_recent_commits("payment-service", 10)))


@mcp.custom_route("/api/reset", methods=["POST"])
async def api_reset(_request: Request) -> JSONResponse:
    res = init_demo_repo(reset=True)
    return JSONResponse({"ok": True, **res})


def create_app():
    ensure_runtime_initialized()
    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    return app


if __name__ == "__main__":
    port = int(os.environ.get("GIT_DEPLOY_MCP_PORT", "8793"))
    host = os.environ.get("AEGISOPS_HOST", "127.0.0.1")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")
