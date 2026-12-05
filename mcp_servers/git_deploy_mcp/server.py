"""Git & Deployment Remediation MCP Server (Streamable HTTP on port 8793)."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse
import uvicorn

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from aegisops.core.config import Settings, get_settings  # noqa: E402
from aegisops.core.exceptions import ApprovalRequiredError, AuthorizationError  # noqa: E402
from aegisops.core.security import ApprovalTokenSigner  # noqa: E402
from aegisops.mcp.security import (  # noqa: E402
    apply_mcp_security,
    build_transport_security,
    check_or_consume_db_approval,
)
from aegisops.sandbox.artifacts import SandboxArtifactManager  # noqa: E402
from aegisops.sandbox.runner import (  # noqa: E402
    SandboxVerifierService,
    checkout_isolated_workspace,
)
from aegisops.sandbox.validator import (  # noqa: E402
    strip_dangerous_tar_member,
    validate_python_ast_safety,
    validate_unified_diff_paths,
)
from mcp_servers.common import (  # noqa: E402
    REPO_DIR,
    append_deployment_record,
    compute_patch_sha256,
    ensure_runtime_initialized,
    normalize_patch_text,
    probe_payment_service,
    read_state,
    run_git,
    update_state,
    validate_commit_sha,
    validate_service_name,
)
from scripts.init_demo_repo import init_demo_repo  # noqa: E402


class ValidationToolError(ToolError, ValueError):
    """Input validation error surfaced cleanly both to Python callers and MCP clients."""


class ApprovalGateToolError(ToolError, ApprovalRequiredError):
    """Human approval failure surfaced cleanly both to ApprovalRequiredError callers and MCP clients."""


class PatchVerificationToolError(ToolError, RuntimeError):
    """Verification/git failure surfaced cleanly both to RuntimeError callers and MCP clients."""


_ACTIVE_SETTINGS: Settings | None = None


def _resolve_settings() -> Settings:
    return _ACTIVE_SETTINGS if _ACTIVE_SETTINGS is not None else get_settings()


def _extract_approval_token(ctx: Context | None, explicit_token: str = "") -> str:
    if ctx is not None and ctx.headers:
        header_val = (
            ctx.headers.get("x-aegisops-approval-token")
            or ctx.headers.get("X-AegisOps-Approval-Token")
        )
        if header_val and header_val.strip():
            return header_val.strip()
    return explicit_token.strip()


def _ensure_jti_unused(jti: str) -> None:
    consumed = set(read_state().get("consumed_jtis", []))
    if jti in consumed:
        raise ApprovalGateToolError("Approval token has already been consumed.")


def _record_consumed_jti(jti: str) -> None:
    state = read_state()
    consumed = list(state.get("consumed_jtis", []))
    if jti not in consumed:
        consumed.append(jti)
    update_state({"consumed_jtis": consumed[-500:]})

from mcp.types import ToolAnnotations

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


def _run_pytest(repo_dir: Path, target: str | None = None, settings: Settings | None = None) -> tuple[bool, str]:
    svc = SandboxVerifierService(settings or _resolve_settings())
    ok, output, _backend, _digest = svc.run_pytest_isolated(repo_dir, target=target)
    return ok, output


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
        tar.add(REPO_DIR, arcname="payment-service", filter=strip_dangerous_tar_member)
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
    changed_files = validate_unified_diff_paths(patch_diff)
    stats = _parse_unified_diff_stats(patch_diff)
    patch_sha = compute_patch_sha256(patch_diff)
    rollback_sha = validate_commit_sha(rollback_target_sha) if rollback_target_sha else state.get("good_baseline_sha", "HEAD")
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
            "changed_files": changed_files,
        },
        indent=2,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
def get_service_health(service: str = "payment-service") -> str:
    """Run live B2C and B2B tax-exempt invoice probes against the payment-service codebase."""
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    health = probe_payment_service(REPO_DIR)
    head_proc = run_git(REPO_DIR, "rev-parse", "--short", "HEAD")
    state = read_state()
    return json.dumps(
        {
            **health,
            "service": clean,
            "current_commit": head_proc.stdout.strip(),
            "metrics_503_fault": state.get("metrics_503_fault", True),
            "deployments_count": len(state.get("deployments", [])),
        },
        indent=2,
    )


@mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
async def apply_verified_hotfix(
    service: str,
    patch_diff: str,
    repro_test_code: str,
    patch_sha256: str,
    incident_id: str,
    verification_summary: str,
    approval_token: str = "",
    ctx: Context | None = None,
) -> str:
    """Apply a sandbox-verified hotfix diff and reproduction test after human approval.

    Security & Verification Gate:
      1. Requires server-side cryptographic X-AegisOps-Approval-Token (HMAC + single-use jti).
      2. Enforces diff path allowlist (src/payment_service/*.py) and Python AST safety checks.
      3. Verifies patch_sha256 matches normalized patch_diff.
      4. Proves FAIL (pre-fix) -> PASS (post-fix) in an isolated fresh clone.
      5. Atomically consumes single-use approval token and records production deploy.
    """
    clean = validate_service_name(service)
    ensure_runtime_initialized()
    resolved_settings = _resolve_settings()

    normalized_patch = normalize_patch_text(patch_diff)
    if not normalized_patch:
        raise ValidationToolError("patch_diff cannot be empty")
    try:
        changed_files = validate_unified_diff_paths(normalized_patch)
        validate_python_ast_safety(repro_test_code, purpose="repro_test_code")
    except ValueError as exc:
        raise ValidationToolError(str(exc)) from exc

    actual_sha = compute_patch_sha256(normalized_patch)
    if actual_sha != patch_sha256.strip().lower():
        raise ValidationToolError(
            f"Patch integrity mismatch: expected sha256={patch_sha256}, got {actual_sha}. "
            "Recompute patch_sha256 via compute_blast_radius before requesting approval."
        )

    raw_token = _extract_approval_token(ctx, approval_token)
    signer = ApprovalTokenSigner(resolved_settings)
    try:
        claims = signer.verify(
            raw_token,
            expected_action="apply_verified_hotfix",
            expected_service=clean,
            expected_patch_sha256=actual_sha,
        )
    except (ApprovalRequiredError, AuthorizationError) as exc:
        raise ApprovalGateToolError(str(exc)) from exc

    _ensure_jti_unused(claims.jti)
    require_db = not resolved_settings.aegisops_demo_mode
    try:
        await check_or_consume_db_approval(
            settings=resolved_settings,
            token_jti=claims.jti,
            expected_action="apply_verified_hotfix",
            expected_patch_sha256=actual_sha,
            consume=False,
            require_db_record=require_db,
        )
    except (ApprovalRequiredError, AuthorizationError) as exc:
        raise ApprovalGateToolError(str(exc)) from exc

    safe_slug = re.sub(r"[^a-z0-9]+", "_", incident_id.lower()).strip("_") or "incident"
    repro_rel = Path("tests") / f"test_repro_{safe_slug}.py"

    def _stage_and_apply_sync() -> str:
        with tempfile.TemporaryDirectory(prefix="aegisops_stage_") as tmp:
            stage_repo = checkout_isolated_workspace(REPO_DIR, Path(tmp), name="payment-service")

            stage_repro = stage_repo / repro_rel
            stage_repro.write_text(repro_test_code.rstrip() + "\n", encoding="utf-8")
            verifier = SandboxVerifierService(resolved_settings)
            pre_ok, pre_out, backend, digest = verifier.run_pytest_isolated(
                stage_repo, target=repro_rel.as_posix()
            )
            if pre_ok:
                raise PatchVerificationToolError(
                    "Pre-patch repro gate FAILED: supplied repro_test_code passed on unpatched code "
                    f"(FAIL->PASS required).\n{pre_out}"
                )

            patch_file = Path(tmp) / "hotfix.patch"
            patch_file.write_text(normalized_patch, encoding="utf-8")
            apply_proc = run_git(stage_repo, "apply", "--whitespace=nowarn", str(patch_file))
            if apply_proc.returncode != 0:
                raise ValidationToolError(f"git apply failed on staging repo: {apply_proc.stderr.strip()}")

            for rel_path in changed_files:
                patched_target = stage_repo / rel_path
                if patched_target.exists():
                    try:
                        validate_python_ast_safety(
                            patched_target.read_text(encoding="utf-8"),
                            purpose=rel_path,
                        )
                    except ValueError as exc:
                        raise ValidationToolError(str(exc)) from exc

            tests_ok, pytest_output, backend, digest = verifier.run_pytest_isolated(stage_repo)
            if not tests_ok:
                raise PatchVerificationToolError(
                    f"Atomic pre-apply pytest gate FAILED; production untouched.\n{pytest_output}"
                )

            SandboxArtifactManager(resolved_settings.aegisops_runtime_dir).write_verification_bundle(
                incident_ref=incident_id,
                service_name=clean,
                patch_sha256=actual_sha,
                verifier_type=backend,
                container_image_digest=digest,
                normalized_diff=normalized_patch,
                repro_test_code=repro_test_code,
                baseline_stdout="(hotfix gate)",
                pre_fix_repro_stdout=pre_out,
                post_fix_stdout=pytest_output,
            )

            prod_apply = run_git(REPO_DIR, "apply", "--whitespace=nowarn", str(patch_file))
            if prod_apply.returncode != 0:
                raise PatchVerificationToolError(f"Production git apply failed: {prod_apply.stderr.strip()}")

            prod_repro = REPO_DIR / repro_rel
            prod_repro.write_text(repro_test_code.rstrip() + "\n", encoding="utf-8")

            run_git(REPO_DIR, "add", *changed_files, repro_rel.as_posix())
            commit_msg = f"fix(b2b): verified hotfix for {incident_id}"
            commit_proc = run_git(REPO_DIR, "commit", "-m", commit_msg)
            if commit_proc.returncode != 0:
                raise PatchVerificationToolError(f"git commit failed: {commit_proc.stderr.strip()}")
            return pytest_output

    pytest_output = await asyncio.to_thread(_stage_and_apply_sync)

    try:
        await check_or_consume_db_approval(
            settings=resolved_settings,
            token_jti=claims.jti,
            expected_action="apply_verified_hotfix",
            expected_patch_sha256=actual_sha,
            consume=True,
            require_db_record=require_db,
        )
    finally:
        _record_consumed_jti(claims.jti)

    new_sha = run_git(REPO_DIR, "rev-parse", "HEAD").stdout.strip()
    health = probe_payment_service(REPO_DIR)
    record = {
        "action": "apply_verified_hotfix",
        "incident_id": incident_id,
        "commit_sha": new_sha,
        "patch_sha256": actual_sha,
        "approved_by": claims.approved_by,
        "approval_jti": claims.jti,
        "repro_test_path": repro_rel.as_posix(),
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
            "approved_by": claims.approved_by,
            "repro_test_path": repro_rel.as_posix(),
            "pytest_passed": True,
            "pytest_summary": pytest_output.splitlines()[-1] if pytest_output else "passed",
            "post_deploy_health": health["status"],
        },
        indent=2,
    )


@mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
async def execute_service_rollback(
    service: str,
    target_commit: str,
    reason: str,
    incident_id: str = "ALT-PAY-500-0302",
    approval_token: str = "",
    ctx: Context | None = None,
) -> str:
    """Roll back the production service repository to a verified ancestor commit after human approval."""
    clean = validate_service_name(service)
    try:
        clean_target = validate_commit_sha(target_commit)
    except ValueError as exc:
        raise ValidationToolError(str(exc)) from exc
    if len(reason.strip()) < 5:
        raise ValidationToolError("Rollback reason must be at least 5 characters.")

    ensure_runtime_initialized()
    resolved_settings = _resolve_settings()

    verify_proc = run_git(REPO_DIR, "rev-parse", "--verify", f"{clean_target}^{{commit}}")
    if verify_proc.returncode != 0:
        raise ValidationToolError(f"Target commit {clean_target!r} does not exist")
    resolved_sha = verify_proc.stdout.strip()
    head_sha = run_git(REPO_DIR, "rev-parse", "HEAD").stdout.strip()
    if resolved_sha == head_sha:
        raise ValidationToolError(f"Target commit {resolved_sha} is already current HEAD")

    anc_proc = run_git(REPO_DIR, "merge-base", "--is-ancestor", resolved_sha, "HEAD")
    if anc_proc.returncode != 0:
        raise ValidationToolError(f"Target commit {resolved_sha} is not an ancestor of HEAD")

    raw_token = _extract_approval_token(ctx, approval_token)
    signer = ApprovalTokenSigner(resolved_settings)
    try:
        claims = signer.verify(
            raw_token,
            expected_action="execute_service_rollback",
            expected_service=clean,
            expected_target_commit=None,
        )
    except (ApprovalRequiredError, AuthorizationError) as exc:
        raise ApprovalGateToolError(str(exc)) from exc

    allowed_targets = {clean_target, resolved_sha}
    if not claims.target_commit or claims.target_commit not in allowed_targets:
        raise ApprovalGateToolError(
            "Approval token target_commit does not match requested rollback target."
        )

    _ensure_jti_unused(claims.jti)
    require_db = not resolved_settings.aegisops_demo_mode
    try:
        await check_or_consume_db_approval(
            settings=resolved_settings,
            token_jti=claims.jti,
            expected_action="execute_service_rollback",
            expected_target_candidates=allowed_targets,
            consume=False,
            require_db_record=require_db,
        )
    except (ApprovalRequiredError, AuthorizationError) as exc:
        raise ApprovalGateToolError(str(exc)) from exc

    def _stage_and_rollback_sync() -> None:
        with tempfile.TemporaryDirectory(prefix="aegisops_rollback_") as tmp:
            stage_repo = checkout_isolated_workspace(REPO_DIR, Path(tmp), name="payment-service")
            run_git(stage_repo, "reset", "--hard", resolved_sha)
            tests_ok, pytest_output, _backend, _digest = SandboxVerifierService(
                resolved_settings
            ).run_pytest_isolated(stage_repo)
            if not tests_ok:
                raise PatchVerificationToolError(
                    f"Rollback target {resolved_sha} failed pytest:\n{pytest_output}"
                )

        reset_proc = run_git(REPO_DIR, "reset", "--hard", resolved_sha)
        if reset_proc.returncode != 0:
            raise PatchVerificationToolError(f"Rollback reset failed: {reset_proc.stderr.strip()}")

    await asyncio.to_thread(_stage_and_rollback_sync)

    try:
        await check_or_consume_db_approval(
            settings=resolved_settings,
            token_jti=claims.jti,
            expected_action="execute_service_rollback",
            expected_target_candidates=allowed_targets,
            consume=True,
            require_db_record=require_db,
        )
    finally:
        _record_consumed_jti(claims.jti)

    health = probe_payment_service(REPO_DIR)
    record = {
        "action": "execute_service_rollback",
        "incident_id": incident_id,
        "target_commit": resolved_sha,
        "approved_by": claims.approved_by,
        "approval_jti": claims.jti,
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
            "approved_by": claims.approved_by,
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
async def api_reset(request: Request) -> JSONResponse:
    resolved_settings = _resolve_settings()
    if not resolved_settings.aegisops_demo_mode:
        return JSONResponse(
            {"error": "FORBIDDEN", "message": "Repository reset disabled outside demo mode."},
            status_code=403,
        )
    role = getattr(request.state, "mcp_role", "")
    if role not in {"operator", "admin"}:
        return JSONResponse(
            {"error": "FORBIDDEN", "message": "Role cannot reset synthetic demo repository."},
            status_code=403,
        )
    res = init_demo_repo(reset=True)
    return JSONResponse({"ok": True, **res})


def create_app(settings: Settings | None = None):
    global _ACTIVE_SETTINGS
    ensure_runtime_initialized()
    resolved_settings = settings or get_settings()
    _ACTIVE_SETTINGS = resolved_settings
    app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=build_transport_security(),
    )
    apply_mcp_security(app, resolved_settings)
    return app


if __name__ == "__main__":
    port = int(os.environ.get("GIT_DEPLOY_MCP_PORT", "8793"))
    host = os.environ.get("AEGISOPS_HOST", "127.0.0.1")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")
