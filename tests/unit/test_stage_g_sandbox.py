"""Stage G unit tests: Docker flags, secret stripping, git hook removal, diff/log/artifact safety."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile

import pytest

from aegisops.core.config import Settings
from aegisops.core.exceptions import SandboxViolationError
from aegisops.sandbox.artifacts import SandboxArtifactManager
from aegisops.sandbox.runner import (
    DockerVerifierRunner,
    SandboxVerifierService,
    build_sanitized_env,
    checkout_isolated_workspace,
    cluster_logs_sandboxed,
    extract_tar_bundle_safely,
    generate_clean_unified_diff,
    parse_pytest_summary,
)
from mcp_servers.common import REPO_DIR
from scripts.init_demo_repo import init_demo_repo
from services.observability.log_generator import generate_rotated_logs


def test_docker_runner_hardened_flags_and_fail_closed_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = DockerVerifierRunner(image="aegisops-verifier:latest")
    cli = runner.build_docker_run_args(workspace_ro=tmp_path, python_args=["-m", "pytest", "-v"])

    assert "--network=none" in cli
    assert "--read-only" in cli
    assert "--cap-drop=ALL" in cli
    assert "--security-opt=no-new-privileges" in cli
    assert "--pids-limit=64" in cli
    assert "--memory=512m" in cli
    assert "--cpus=1.0" in cli
    assert "--user" in cli and "10001:10001" in cli
    assert any(arg.endswith(":/workspace/repo:ro") for arg in cli)
    assert not any("docker.sock" in arg for arg in cli)

    # Production config refuses insecure isolated_subprocess mode
    with pytest.raises(ValueError, match="container isolation"):
        Settings(
            _env_file=None,
            aegisops_env="production",
            aegisops_demo_mode=False,
            aegisops_allowed_origins="https://aegisops.example.com",
            database_ssl_mode="require",
            aegisops_jwt_secret="x" * 32,
            aegisops_approval_hmac_secret="y" * 32,
            aegisops_webhook_secret="z" * 32,
            mcp_service_token="w" * 32,
            sandbox_verifier_mode="isolated_subprocess",
        )

    # When mode='docker' and daemon/image unavailable, fail CLOSED with SandboxError
    cfg_docker = Settings(aegisops_env="test", sandbox_verifier_mode="docker")
    svc = SandboxVerifierService(cfg_docker)
    monkeypatch.setattr(svc._docker, "inspect_daemon_and_image", lambda: (False, ""))
    with pytest.raises(SandboxViolationError, match="requires a running Docker daemon"):
        svc.resolve_backend()


def test_sanitized_env_strips_all_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "AEGISOPS_JWT_SECRET",
        "AEGISOPS_APPROVAL_HMAC_SECRET",
        "DATABASE_URL",
        "SUPABASE_SERVICE_ROLE_KEY",
        "GEMINI_API_KEY",
        "MCP_SERVICE_TOKEN",
        "TRUEFORGE_TOKEN",
    ):
        monkeypatch.setenv(key, f"sensitive-{key}")

    env = build_sanitized_env(tmp_path / "iso_tmp", repo_src=tmp_path / "repo" / "src")
    for sensitive in (
        "AEGISOPS_JWT_SECRET",
        "AEGISOPS_APPROVAL_HMAC_SECRET",
        "DATABASE_URL",
        "SUPABASE_SERVICE_ROLE_KEY",
        "GEMINI_API_KEY",
        "MCP_SERVICE_TOKEN",
        "TRUEFORGE_TOKEN",
    ):
        assert sensitive not in env
    assert env["HOME"] == str(tmp_path / "iso_tmp")
    assert env["PYTHONPATH"] == str(tmp_path / "repo" / "src")


def test_checkout_strips_git_hooks_and_generates_clean_diff(tmp_path: Path) -> None:
    init_demo_repo(reset=True)
    ws = checkout_isolated_workspace(REPO_DIR, tmp_path / "ws")
    assert not (ws / ".git" / "hooks").exists()

    tax_py = ws / "src" / "payment_service" / "tax_calculator.py"
    orig = tax_py.read_text(encoding="utf-8")
    fixed = orig.replace(
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0",
    )
    tax_py.write_text(fixed, encoding="utf-8")

    diff = generate_clean_unified_diff(ws, target_path="src/")
    assert "--- a/src/payment_service/tax_calculator.py" in diff
    assert "+++ b/src/payment_service/tax_calculator.py" in diff


def test_cluster_logs_sandboxed_and_tar_safety(tmp_path: Path) -> None:
    log_path = tmp_path / "rotated.log"
    generate_rotated_logs(log_path, line_count=1200, seed=11)
    summary = cluster_logs_sandboxed(log_path)
    assert summary["total_lines"] == 1200
    assert any("ZeroDivisionError" in exc for exc, _ in summary["top_exceptions"])

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="payment-service/../../evil.py")
        data = b"print(1)"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Unsafe tar member"):
        extract_tar_bundle_safely(buf.getvalue(), tmp_path / "tar_out")


def test_artifact_manager_sanitizes_paths_and_writes_manifest(tmp_path: Path) -> None:
    mgr = SandboxArtifactManager(tmp_path / "runtime")
    bundle_dir, files = mgr.write_verification_bundle(
        incident_ref="../../etc/passwd",
        service_name="payment-service",
        patch_sha256="abcdef0123456789" * 4,
        verifier_type="isolated_subprocess",
        container_image_digest="host-subprocess-isolated:no-docker-daemon",
        normalized_diff="--- a/src/payment_service/a.py\n+++ b/src/payment_service/a.py\n",
        repro_test_code="def test_x(): assert 1 == 1\n",
        baseline_stdout="6 passed",
        pre_fix_repro_stdout="1 failed",
        post_fix_stdout="7 passed",
    )
    assert (tmp_path / "runtime" / "artifacts").resolve() in bundle_dir.resolve().parents
    assert set(files) == {
        "patch.diff",
        "repro_test.py",
        "baseline_pytest.log",
        "prefx_repro.log",
        "postfx_pytest.log",
        "manifest.json",
    }
    manifest = json.loads(Path(files["manifest.json"]).read_text(encoding="utf-8"))
    assert manifest["verifier_type"] == "isolated_subprocess"


def test_parse_pytest_summary() -> None:
    c1 = parse_pytest_summary("====== 7 passed in 0.34s ======")
    assert (c1.total, c1.passed, c1.failed, c1.skipped) == (7, 7, 0, 0)
    c2 = parse_pytest_summary("====== 1 failed, 5 passed, 1 skipped in 0.80s ======")
    assert (c2.total, c2.passed, c2.failed, c2.skipped) == (7, 5, 1, 1)
    c3 = parse_pytest_summary("====== 2 errors in 0.12s ======")
    assert (c3.total, c3.errors) == (2, 2)
