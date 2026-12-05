"""Stage E unit & HTTP security tests for Git/Deploy MCP."""

from __future__ import annotations

import base64
import io
import json
import tarfile

import httpx
import pytest

from aegisops.core.config import Settings
from aegisops.core.security import ApprovalTokenSigner, Role, issue_access_token
from aegisops.sandbox.validator import (
    validate_python_ast_safety,
    validate_unified_diff_paths,
)
from mcp_servers.common import compute_patch_sha256
from mcp_servers.git_deploy_mcp.server import (
    compute_blast_radius,
    create_app as create_git_app,
    export_repo_bundle,
    get_service_health,
    git_commit_diff,
    git_recent_commits,
)
from scripts.init_demo_repo import init_demo_repo


def test_diff_validator_blocks_unsafe_paths_symlinks_and_binary_patches() -> None:
    valid_diff = (
        "diff --git a/src/payment_service/tax_calculator.py b/src/payment_service/tax_calculator.py\n"
        "--- a/src/payment_service/tax_calculator.py\n"
        "+++ b/src/payment_service/tax_calculator.py\n"
        "@@ -45,3 +45,3 @@\n"
        "-    effective_tax_share = round(tax_amount / taxable_subtotal, 4)\n"
        "+    effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0\n"
    )
    assert validate_unified_diff_paths(valid_diff) == ["src/payment_service/tax_calculator.py"]

    disallowed_diffs = [
        "",
        "diff --git a/tests/test_tax_calculator.py b/tests/test_tax_calculator.py\n--- a/tests/test_tax_calculator.py\n+++ b/tests/test_tax_calculator.py\n",
        "diff --git a/../secret.py b/../secret.py\n--- a/../secret.py\n+++ b/../secret.py\n",
        "diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n",
        "diff --git a/src/payment_service/evil.py b/src/payment_service/evil.py\nnew file mode 120000\n--- /dev/null\n+++ b/src/payment_service/evil.py\n",
        "diff --git a/src/payment_service/a.py b/src/payment_service/a.py\nGIT binary patch\nliteral 0\n",
    ]
    for bad_diff in disallowed_diffs:
        with pytest.raises(ValueError):
            validate_unified_diff_paths(bad_diff)


def test_ast_validator_blocks_dangerous_imports_and_builtins() -> None:
    safe_repro = (
        "from payment_service import CustomerTier, InvoiceLineItem, InvoiceRequest, calculate_invoice_tax\n\n"
        "def test_ok():\n"
        "    assert 1 + 1 == 2\n"
    )
    validate_python_ast_safety(safe_repro, purpose="repro_test_code")

    dangerous_samples = [
        "import subprocess\ndef test_bad(): subprocess.run(['id'])\n",
        "import socket\ndef test_bad(): pass\n",
        "from os import system\ndef test_bad(): system('whoami')\n",
        "import os\ndef test_bad(): return dict(os.environ)\n",
        "def test_bad(): eval('1+1')\n",
        "def test_bad(): exec('x=1')\n",
        "def test_bad(): open('/etc/passwd')\n",
        "def test_bad(:\n",
    ]
    for bad in dangerous_samples:
        with pytest.raises(ValueError):
            validate_python_ast_safety(bad, purpose="repro_test_code")


def test_read_only_git_tools_health_and_tar_hook_stripping() -> None:
    init_demo_repo(reset=True)
    commits_payload = json.loads(git_recent_commits("payment-service", 10))
    commits = commits_payload["commits"]
    assert len(commits) == 4
    latest_sha = commits[0]["sha"]

    diff_out = git_commit_diff("payment-service", latest_sha)
    assert "tax_calculator.py" in diff_out

    health = json.loads(get_service_health("payment-service"))
    assert health["service"] == "payment-service"
    assert health["status"] == "DEGRADED"

    bundle = json.loads(export_repo_bundle("payment-service"))
    tar_bytes = base64.b64decode(bundle["payload_base64"])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        names = [m.name for m in tar.getmembers()]
        assert not any("/.git/hooks" in n for n in names)
        assert not any(m.issym() or m.islnk() for m in tar.getmembers())

    sample_patch = (
        "--- a/src/payment_service/tax_calculator.py\n"
        "+++ b/src/payment_service/tax_calculator.py\n"
        "@@ -48,1 +48,1 @@\n"
        "-    effective_tax_share = round(tax_amount / taxable_subtotal, 4)\n"
        "+    effective_tax_share = 0.0\n"
    )
    blast = json.loads(compute_blast_radius("payment-service", sample_patch))
    assert blast["patch_sha256"] == compute_patch_sha256(sample_patch)
    assert blast["changed_files"] == ["src/payment_service/tax_calculator.py"]

    with pytest.raises(ValueError):
        compute_blast_radius("payment-service", sample_patch, rollback_target_sha="HEAD~1")


def test_approval_token_signer_rejects_tampered_sha_and_action() -> None:
    cfg = Settings(aegisops_env="test")
    signer = ApprovalTokenSigner(cfg)
    tok, _jti = signer.mint(
        approval_id="ap-1",
        incident_id="inc-1",
        run_id="run-1",
        action="apply_verified_hotfix",
        service="payment-service",
        approved_by="sre-lead",
        patch_sha256="a" * 64,
    )
    with pytest.raises(Exception):
        signer.verify(
            tok,
            expected_action="apply_verified_hotfix",
            expected_service="payment-service",
            expected_patch_sha256="b" * 64,
        )
    with pytest.raises(Exception):
        signer.verify(
            tok,
            expected_action="execute_service_rollback",
            expected_service="payment-service",
            expected_target_commit="1234567",
        )


@pytest.mark.asyncio
async def test_git_http_security_auth_cors_and_demo_reset_guard() -> None:
    # Test with demo mode disabled first -> /api/reset must stay forbidden even for ADMIN
    cfg_nodemo = Settings(
        aegisops_env="test",
        aegisops_demo_mode=False,
        aegisops_mcp_service_secret="unit-git-mcp-secret-xyz",
        aegisops_cors_allowed_origins="http://localhost:5173",
    )
    app_nodemo = create_git_app(cfg_nodemo)
    op_jwt = issue_access_token(cfg_nodemo, subject_id="op-e", role=Role.OPERATOR)
    viewer_jwt = issue_access_token(cfg_nodemo, subject_id="viewer-e", role=Role.VIEWER)
    approver_jwt = issue_access_token(cfg_nodemo, subject_id="approver-e", role=Role.APPROVER)

    async with app_nodemo.router.lifespan_context(app_nodemo):
        transport = httpx.ASGITransport(app=app_nodemo)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8793") as client:
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/api/commits")).status_code == 401
            assert (await client.post("/api/reset")).status_code == 401
            assert (await client.post("/mcp", json={})).status_code == 401

            assert (
                await client.get("/api/commits", headers={"Authorization": f"Bearer {viewer_jwt}"})
            ).status_code == 403

            r_bad_host = await client.get(
                "/api/commits",
                headers={"Authorization": f"Bearer {op_jwt}", "Host": "evil.attacker.com:8793"},
            )
            assert r_bad_host.status_code == 421

            r_cors_bad = await client.options(
                "/mcp",
                headers={
                    "Origin": "https://evil.attacker.example",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert r_cors_bad.headers.get("access-control-allow-origin") != "https://evil.attacker.example"

            # Outside demo mode, /api/reset is blocked (403) even for operator
            assert (
                await client.post("/api/reset", headers={"Authorization": f"Bearer {op_jwt}"})
            ).status_code == 403

    # In demo mode, OPERATOR can reset, APPROVER still blocked (403)
    cfg_demo = Settings(
        aegisops_env="test",
        aegisops_demo_mode=True,
        aegisops_mcp_service_secret="unit-git-mcp-secret-xyz",
        aegisops_cors_allowed_origins="http://localhost:5173",
    )
    app_demo = create_git_app(cfg_demo)
    async with app_demo.router.lifespan_context(app_demo):
        transport = httpx.ASGITransport(app=app_demo)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8793") as client:
            assert (
                await client.post("/api/reset", headers={"Authorization": f"Bearer {approver_jwt}"})
            ).status_code == 403
            r_ok = await client.post("/api/reset", headers={"Authorization": f"Bearer {op_jwt}"})
            assert r_ok.status_code == 200
            assert r_ok.json()["ok"] is True
