"""Shared state, validation, and runtime helpers for AegisOps MCP servers."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
RUNTIME_DIR = ROOT_DIR / ".aegisops" / "runtime"
REPO_DIR = RUNTIME_DIR / "payment-service"
LOG_PATH = RUNTIME_DIR / "logs" / "payment-service-rotated.log"
STATE_PATH = RUNTIME_DIR / "state.json"

ALLOWED_SERVICES = {"payment-service"}
_STATE_LOCK = threading.Lock()


def ensure_runtime_initialized() -> None:
    """Initialize the demo repo, logs, and state file if missing."""
    if REPO_DIR.exists() and LOG_PATH.exists() and STATE_PATH.exists():
        return
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from scripts.init_demo_repo import init_demo_repo

    init_demo_repo(reset=True)


def validate_service_name(service: str) -> str:
    """Reject unknown or path-traversal service identifiers."""
    clean = service.strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        raise ValueError(f"Invalid service identifier: {service!r}")
    if clean not in ALLOWED_SERVICES:
        raise ValueError(f"Unknown service {clean!r}; expected one of {sorted(ALLOWED_SERVICES)}")
    return clean


def validate_commit_sha(commit_sha: str) -> str:
    """Ensure commit_sha is a safe git revision token without shell metacharacters."""
    clean = commit_sha.strip()
    if not re.fullmatch(r"[A-Za-z0-9._~^/-]{1,64}", clean) or clean.startswith("-"):
        raise ValueError(f"Invalid git revision reference: {commit_sha!r}")
    return clean


def normalize_patch_text(patch_diff: str) -> str:
    """Normalize line endings so patch SHA-256 verification is deterministic across OSes."""
    normalized = patch_diff.replace("\r\n", "\n").strip("\n")
    return f"{normalized}\n" if normalized else ""


def compute_patch_sha256(patch_diff: str) -> str:
    """Compute SHA-256 hex digest of a normalized unified diff."""
    normalized = normalize_patch_text(patch_diff)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def read_state() -> dict[str, Any]:
    """Read runtime state JSON safely."""
    ensure_runtime_initialized()
    with _STATE_LOCK:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))


def update_state(patch: dict[str, Any]) -> dict[str, Any]:
    """Merge updates into runtime state JSON atomically."""
    ensure_runtime_initialized()
    with _STATE_LOCK:
        current = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        current.update(patch)
        STATE_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return current


def append_deployment_record(record: dict[str, Any]) -> dict[str, Any]:
    """Append a hotfix/rollback deployment audit record to runtime state."""
    ensure_runtime_initialized()
    with _STATE_LOCK:
        current = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        deployments = list(current.get("deployments", []))
        deployments.append(record)
        current["deployments"] = deployments
        STATE_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return current


def run_git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run git inside the specified repository."""
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "AegisOps Remediation Bot")
    env.setdefault("GIT_AUTHOR_EMAIL", "aegisops-bot@aegisops.local")
    env.setdefault("GIT_COMMITTER_NAME", "AegisOps Remediation Bot")
    env.setdefault("GIT_COMMITTER_EMAIL", "aegisops-bot@aegisops.local")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def probe_payment_service(repo_dir: Path | None = None) -> dict[str, Any]:
    """Execute live Python probes against the current target payment-service code."""
    target = repo_dir or REPO_DIR
    probe_script = (
        "import json, sys; "
        f"sys.path.insert(0, {str(target / 'src')!r}); "
        "from payment_service import handle_calculate_tax, handle_health; "
        "b2c_status, b2c_body = handle_calculate_tax({"
        "'invoice_id':'PROBE-B2C','customer_id':'c1','customer_tier':'B2C','region':'US-CA',"
        "'items':[{'sku':'PRO-1','description':'Pro','unit_price':100.0,'quantity':1}]}); "
        "b2b_status, b2b_body = handle_calculate_tax({"
        "'invoice_id':'PROBE-B2B','customer_id':'ent-1','customer_tier':'B2B','region':'US-CA',"
        "'is_tax_exempt':True,'tax_exempt_cert_id':'EX-991',"
        "'items':[{'sku':'ENT-1','description':'Enterprise','unit_price':500.0,'quantity':1}]}); "
        "print(json.dumps({'health': handle_health(), 'b2c': {'status': b2c_status, 'body': b2c_body}, "
        "'b2b_tax_exempt': {'status': b2b_status, 'body': b2b_body}}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_script],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        return {
            "service": "payment-service",
            "status": "UNHEALTHY",
            "error_rate_pct": 100.0,
            "probe_error": proc.stderr.strip() or proc.stdout.strip(),
        }
    data = json.loads(proc.stdout.strip())
    b2c_ok = data["b2c"]["status"] == 200
    b2b_ok = data["b2b_tax_exempt"]["status"] == 200
    healthy = b2c_ok and b2b_ok
    return {
        "service": "payment-service",
        "status": "HEALTHY" if healthy else "DEGRADED",
        "http_500_error_rate_pct": 0.0 if healthy else 14.8,
        "probes": data,
    }
