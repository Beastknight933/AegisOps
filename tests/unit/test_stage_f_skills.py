"""Stage F validation tests for custom AegisOps skills and hardened sandbox scripts."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
from pathlib import Path
import tarfile

import pytest

from mcp_servers.git_deploy_mcp.server import export_repo_bundle
from scripts.init_demo_repo import init_demo_repo

ROOT_DIR = Path(__file__).resolve().parents[2]
SKILLS_DIR = ROOT_DIR / "skills"

_UNPACK_PATH = SKILLS_DIR / "sandbox-repro" / "scripts" / "unpack_and_test.py"
_SPEC = importlib.util.spec_from_file_location("unpack_and_test", _UNPACK_PATH)
assert _SPEC and _SPEC.loader
_UNPACK_MOD = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_UNPACK_MOD)

_CLUSTER_PATH = SKILLS_DIR / "log-forensics" / "scripts" / "cluster_logs.py"
_CSPEC = importlib.util.spec_from_file_location("cluster_logs", _CLUSTER_PATH)
assert _CSPEC and _CSPEC.loader
_CLUSTER_MOD = importlib.util.module_from_spec(_CSPEC)
_CSPEC.loader.exec_module(_CLUSTER_MOD)


@pytest.mark.parametrize("skill_name", ["log-forensics", "sandbox-repro", "incident-brief"])
def test_skill_markdown_has_required_contract_sections(skill_name: str) -> None:
    skill_path = SKILLS_DIR / skill_name / "SKILL.md"
    assert skill_path.exists(), f"Missing {skill_path}"
    content = skill_path.read_text(encoding="utf-8")

    # YAML frontmatter checks
    assert content.startswith("---\n")
    assert f"name: {skill_name}\n" in content
    assert "\ndescription: " in content

    # Required operational contract sections
    for section in (
        "## 1. Input Requirements",
        "## 2. Actionable Procedure",
        "## 3. Output Contract",
        "## 4. Error Handling",
        "## 5. Security Rules",
    ):
        assert section in content, f"{skill_name} missing required section: {section}"


def test_skills_reference_current_mcp_tools_not_deprecated_names() -> None:
    brief = (SKILLS_DIR / "incident-brief" / "SKILL.md").read_text(encoding="utf-8")
    assert "save_incident_memory" in brief
    assert "memory_add" not in brief
    assert "memory_search" not in brief

    forensics = (SKILLS_DIR / "log-forensics" / "SKILL.md").read_text(encoding="utf-8")
    assert "search_incident_memory" in forensics
    assert "query_live_metrics" in forensics
    assert "get_log_archive_info" in forensics

    repro = (SKILLS_DIR / "sandbox-repro" / "SKILL.md").read_text(encoding="utf-8")
    assert "export_repo_bundle" in repro
    assert "compute_blast_radius" in repro
    assert "X-AegisOps-Approval-Token" in repro


def test_unpack_script_strips_hooks_and_blocks_traversal_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    init_demo_repo(reset=True)
    bundle = json.loads(export_repo_bundle("payment-service"))
    tar_bytes = base64.b64decode(bundle["payload_base64"])

    # Safe extraction works and excludes .git/hooks
    extracted = _UNPACK_MOD.safe_extract_bundle_bytes(tar_bytes, tmp_path / "safe")
    assert (extracted / "src" / "payment_service" / "tax_calculator.py").exists()
    assert not (extracted / ".git" / "hooks").exists()

    # Traversal archive rejected
    buf_trav = io.BytesIO()
    with tarfile.open(fileobj=buf_trav, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="payment-service/../../etc/pwned")
        data = b"pwned"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(ValueError, match="Unsafe tar member"):
        _UNPACK_MOD.safe_extract_bundle_bytes(buf_trav.getvalue(), tmp_path / "trav")

    # Symlink archive rejected
    buf_sym = io.BytesIO()
    with tarfile.open(fileobj=buf_sym, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="payment-service/evil_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tar.addfile(info)
    with pytest.raises(ValueError, match="Unsafe tar member"):
        _UNPACK_MOD.safe_extract_bundle_bytes(buf_sym.getvalue(), tmp_path / "sym")

    # Wrong root entry rejected
    buf_root = io.BytesIO()
    with tarfile.open(fileobj=buf_root, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="other-repo/file.py")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"pass"))
    with pytest.raises(ValueError, match="Unexpected root entry"):
        _UNPACK_MOD.safe_extract_bundle_bytes(buf_root.getvalue(), tmp_path / "root")

    # Sensitive environment keys stripped from sandbox subprocesses
    monkeypatch.setenv("AEGISOPS_AUTH_JWT_SECRET", "super-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    child_env = _UNPACK_MOD._sanitized_env()
    assert "AEGISOPS_AUTH_JWT_SECRET" not in child_env
    assert "DATABASE_URL" not in child_env


def test_cluster_logs_handles_generic_corr_ids(tmp_path: Path) -> None:
    log_file = tmp_path / "custom.log"
    log_file.write_text(
        '2026-12-05T00:00:01Z ERROR POST /api/v1/invoices/calculate-tax 500 corr=corr-custom-42\n'
        '  File "src/payment_service/tax_calculator.py", line 48, in calculate_invoice_tax\n'
        'ZeroDivisionError: float division by zero\n',
        encoding="utf-8",
    )
    summary = _CLUSTER_MOD.summarize_log_file(log_file)
    assert summary["sample_correlation_ids"] == ["corr-custom-42"]
