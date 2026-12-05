"""Integration tests for Streamable HTTP MCP servers, gates, and security checks."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import threading
import time

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import httpx
import pytest
import uvicorn

from aegisops.core.config import Settings
from aegisops.core.exceptions import ApprovalRequiredError
from aegisops.core.security import ApprovalTokenSigner

from mcp_servers.common import compute_patch_sha256, validate_commit_sha, validate_service_name
from mcp_servers.git_deploy_mcp.server import (
    apply_verified_hotfix,
    compute_blast_radius,
    create_app as create_git_app,
    execute_service_rollback,
    export_repo_bundle,
    git_commit_diff,
    git_recent_commits,
)
from mcp_servers.observability_mcp.server import (
    create_app as create_obs_app,
    get_log_archive_info,
    get_rotated_log_archive,
    get_service_health,
    list_active_alerts,
    query_live_metrics,
)
from scripts.init_demo_repo import init_demo_repo


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_input_validation_rejects_traversal_and_flags() -> None:
    with pytest.raises(ValueError):
        validate_service_name("../payment-service")
    with pytest.raises(ValueError):
        validate_service_name("unknown-service")
    with pytest.raises(ValueError):
        validate_commit_sha("--exec=whoami")
    with pytest.raises(ValueError):
        validate_commit_sha("HEAD; rm -rf /")


@pytest.mark.asyncio
async def test_end_to_end_forensics_hotfix_gate_and_rollback(tmp_path: Path) -> None:
    cfg = Settings(aegisops_env="test")
    signer = ApprovalTokenSigner(cfg)
    info = init_demo_repo(reset=True)
    good_sha = str(info["good_baseline_sha"])

    # 1. Live alerts + simulated 503 failover
    alerts = json.loads(list_active_alerts("payment-service"))
    assert len(alerts["active_alerts"]) == 1
    assert alerts["active_alerts"][0]["alert_id"] == "ALT-PAY-500-0302"

    with pytest.raises(RuntimeError, match="503"):
        query_live_metrics("payment-service")

    archive_meta = json.loads(get_log_archive_info("payment-service"))
    assert archive_meta["archives"][0]["line_count"] == 6800

    raw_logs = get_rotated_log_archive("payment-service", "latest")
    assert "ZeroDivisionError" in raw_logs
    assert len(raw_logs.splitlines()) == 6800

    pre_health = json.loads(get_service_health("payment-service"))
    assert pre_health["status"] == "DEGRADED"
    assert pre_health["probes"]["b2b_tax_exempt"]["status"] == 500

    # 2. Git blame & sandbox repo bundle extraction
    commits = json.loads(git_recent_commits("payment-service", 10))["commits"]
    assert len(commits) == 4
    diff_text = git_commit_diff("payment-service", commits[0]["sha"])
    assert "tax_calculator.py" in diff_text

    bundle = json.loads(export_repo_bundle("payment-service"))
    tar_bytes = base64.b64decode(bundle["payload_base64"])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        tar.extractall(tmp_path, filter="data")

    sandbox_repo = tmp_path / "payment-service"
    assert (sandbox_repo / "src" / "payment_service" / "tax_calculator.py").exists()

    # 3. Create failing repro test inside sandbox & verify FAIL -> fix -> PASS
    repro_code = '''from payment_service import CustomerTier, InvoiceLineItem, InvoiceRequest, calculate_invoice_tax

def test_b2b_tax_exempt_invoice_does_not_divide_by_zero():
    req = InvoiceRequest(
        invoice_id="INV-REPRO-1",
        customer_id="ent-1",
        customer_tier=CustomerTier.B2B,
        is_tax_exempt=True,
        tax_exempt_cert_id="EX-100",
        items=[InvoiceLineItem(sku="ENT-1", description="Enterprise", unit_price=500.0, quantity=1)],
    )
    res = calculate_invoice_tax(req)
    assert res.tax_amount == 0.0
    assert res.effective_tax_share == 0.0
    assert res.total_due == 500.0
'''
    (sandbox_repo / "tests" / "test_repro_incident.py").write_text(repro_code, encoding="utf-8")
    fail_proc = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=sandbox_repo, check=False)
    assert fail_proc.returncode != 0

    tax_file = sandbox_repo / "src" / "payment_service" / "tax_calculator.py"
    original_src = tax_file.read_text(encoding="utf-8")
    patched_src = original_src.replace(
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4) if taxable_subtotal > 0 else 0.0",
    )
    assert patched_src != original_src
    tax_file.write_text(patched_src, encoding="utf-8")

    pass_proc = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=sandbox_repo, check=False)
    assert pass_proc.returncode == 0

    patch_diff = subprocess.run(
        ["git", "diff", "src/"], cwd=sandbox_repo, capture_output=True, text=True, check=True
    ).stdout
    blast = json.loads(compute_blast_radius("payment-service", patch_diff))
    assert blast["changed_files"] == ["src/payment_service/tax_calculator.py"]
    assert blast["rollback_target_sha"] == good_sha

    # 4. Integrity & approval gates: missing token or wrong SHA blocked before touching prod
    with pytest.raises(ApprovalRequiredError):
        await apply_verified_hotfix(
            service="payment-service",
            patch_diff=patch_diff,
            repro_test_code=repro_code,
            patch_sha256=blast["patch_sha256"],
            incident_id="ALT-PAY-500-0302",
            verification_summary="missing approval token",
        )

    with pytest.raises(ValueError, match="Patch integrity mismatch"):
        await apply_verified_hotfix(
            service="payment-service",
            patch_diff=patch_diff,
            repro_test_code=repro_code,
            patch_sha256="0" * 64,
            incident_id="ALT-PAY-500-0302",
            verification_summary="should fail",
        )

    # 5. Integrity check: broken patch that fails pytest must be blocked (even with approval token)
    broken_src = original_src.replace(
        "effective_tax_share = round(tax_amount / taxable_subtotal, 4)",
        "effective_tax_share = 999.0\n    taxable_subtotal = -1.0\n    total_due = -1.0\n    raise RuntimeError('broken')",
    )
    tax_file.write_text(broken_src, encoding="utf-8")
    bad_diff = subprocess.run(
        ["git", "diff", "src/"], cwd=sandbox_repo, capture_output=True, text=True, check=True
    ).stdout
    bad_sha = compute_patch_sha256(bad_diff)
    bad_token, _ = signer.mint(
        approval_id="test-bad",
        incident_id="ALT-PAY-500-0302",
        run_id="run-bad",
        action="apply_verified_hotfix",
        service="payment-service",
        approved_by="sre-lead",
        patch_sha256=bad_sha,
    )
    with pytest.raises(RuntimeError, match="pytest gate FAILED"):
        await apply_verified_hotfix(
            service="payment-service",
            patch_diff=bad_diff,
            repro_test_code=repro_code,
            patch_sha256=bad_sha,
            incident_id="ALT-PAY-500-0302",
            verification_summary="broken patch",
            approval_token=bad_token,
        )

    # 6. Apply valid verified hotfix with minted approval token -> prod becomes HEALTHY
    good_token, _ = signer.mint(
        approval_id="test-good-hotfix",
        incident_id="ALT-PAY-500-0302",
        run_id="run-good",
        action="apply_verified_hotfix",
        service="payment-service",
        approved_by="sre-lead",
        patch_sha256=blast["patch_sha256"],
    )
    apply_res = json.loads(
        await apply_verified_hotfix(
            service="payment-service",
            patch_diff=patch_diff,
            repro_test_code=repro_code,
            patch_sha256=blast["patch_sha256"],
            incident_id="ALT-PAY-500-0302",
            verification_summary="pytest passed",
            approval_token=good_token,
        )
    )
    assert apply_res["ok"] is True
    assert apply_res["post_deploy_health"] == "HEALTHY"
    assert json.loads(get_service_health("payment-service"))["status"] == "HEALTHY"

    # Replaying consumed approval token must be rejected
    with pytest.raises(ApprovalRequiredError, match="consumed"):
        await apply_verified_hotfix(
            service="payment-service",
            patch_diff=patch_diff,
            repro_test_code=repro_code,
            patch_sha256=blast["patch_sha256"],
            incident_id="ALT-PAY-500-0302",
            verification_summary="replay attempt",
            approval_token=good_token,
        )

    # 7. Reset & test rollback path with minted approval token
    init_demo_repo(reset=True)
    assert json.loads(get_service_health("payment-service"))["status"] == "DEGRADED"
    rb_token, _ = signer.mint(
        approval_id="test-good-rb",
        incident_id="ALT-PAY-500-0302",
        run_id="run-rb",
        action="execute_service_rollback",
        service="payment-service",
        approved_by="sre-lead",
        target_commit=good_sha,
    )
    rb_res = json.loads(
        await execute_service_rollback(
            service="payment-service",
            target_commit=good_sha,
            reason="Operator rejected hotfix during peak traffic",
            incident_id="ALT-PAY-500-0302",
            approval_token=rb_token,
        )
    )
    assert rb_res["ok"] is True
    assert rb_res["post_deploy_health"] == "HEALTHY"
    init_demo_repo(reset=True)


@pytest.mark.asyncio
async def test_streamable_http_mcp_servers_live() -> None:
    init_demo_repo(reset=True)
    obs_port = _free_port()
    git_port = _free_port()
    cfg = Settings(aegisops_env="test")

    obs_server = uvicorn.Server(uvicorn.Config(create_obs_app(cfg), host="127.0.0.1", port=obs_port, log_level="error"))
    git_server = uvicorn.Server(uvicorn.Config(create_git_app(cfg), host="127.0.0.1", port=git_port, log_level="error"))

    t_obs = threading.Thread(target=obs_server.run, daemon=True)
    t_git = threading.Thread(target=git_server.run, daemon=True)
    t_obs.start()
    t_git.start()

    try:
        for _ in range(30):
            if obs_server.started and git_server.started:
                break
            time.sleep(0.1)

        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"}
        ) as obs_http_client:
            async with streamable_http_client(
                f"http://127.0.0.1:{obs_port}/mcp",
                http_client=obs_http_client,
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    names = {t.name for t in tools_res.tools}
                    assert {
                        "list_active_alerts",
                        "query_live_metrics",
                        "get_log_archive_info",
                        "get_rotated_log_archive",
                        "get_service_health",
                        "search_incident_memory",
                        "save_incident_memory",
                    } <= names
                    res = await session.call_tool("get_service_health", {"service": "payment-service"})
                    payload = json.loads(res.content[0].text)
                    assert payload["status"] == "DEGRADED"

        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {cfg.resolved_mcp_token()}"}
        ) as git_http_client:
            async with streamable_http_client(
                f"http://127.0.0.1:{git_port}/mcp",
                http_client=git_http_client,
            ) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    by_name = {t.name: t for t in tools_res.tools}
                    assert "get_service_health" in by_name
                    assert by_name["get_service_health"].annotations.read_only_hint is True
                    assert by_name["apply_verified_hotfix"].annotations.destructive_hint is True
                    assert by_name["execute_service_rollback"].annotations.destructive_hint is True
                    assert by_name["git_recent_commits"].annotations.read_only_hint is True
    finally:
        obs_server.should_exit = True
        git_server.should_exit = True
        t_obs.join(timeout=3)
        t_git.join(timeout=3)
