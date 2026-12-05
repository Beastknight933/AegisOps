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

from contextlib import contextmanager
import os

ALLOWED_SERVICES = {"payment-service"}
_STATE_LOCK = threading.Lock()


@contextmanager
def _state_file_lock():
    """Serialize state.json updates across threads and local OS processes."""
    lock_path = STATE_PATH.with_name(f"{STATE_PATH.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _STATE_LOCK:
        with lock_path.open("a+b") as lock_handle:
            if os.name == "nt":
                import msvcrt

                lock_handle.seek(0)
                msvcrt.locking(lock_handle.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    lock_handle.seek(0)
                    msvcrt.locking(lock_handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON via sibling temp file and atomic os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp_path, path)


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
    """Ensure commit_sha is strictly a hex SHA (7-40 chars) or HEAD without git rev expressions."""
    clean = commit_sha.strip()
    if not re.fullmatch(r"(?:[0-9a-fA-F]{7,40}|HEAD)", clean):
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
    """Read runtime state JSON safely under thread + process lock."""
    ensure_runtime_initialized()
    with _state_file_lock():
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))


def update_state(patch: dict[str, Any]) -> dict[str, Any]:
    """Merge updates into runtime state JSON atomically."""
    ensure_runtime_initialized()
    with _state_file_lock():
        current = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        current.update(patch)
        _atomic_write_json(STATE_PATH, current)
        return current


def append_deployment_record(record: dict[str, Any]) -> dict[str, Any]:
    """Append a hotfix/rollback deployment audit record atomically under file lock."""
    ensure_runtime_initialized()
    with _state_file_lock():
        current = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        deployments = list(current.get("deployments", []))
        deployments.append(record)
        current["deployments"] = deployments
        _atomic_write_json(STATE_PATH, current)
        return current


def run_git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run git inside the specified repository with git hooks disabled."""
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "AegisOps Remediation Bot")
    env.setdefault("GIT_AUTHOR_EMAIL", "aegisops-bot@aegisops.local")
    env.setdefault("GIT_COMMITTER_NAME", "AegisOps Remediation Bot")
    env.setdefault("GIT_COMMITTER_EMAIL", "aegisops-bot@aegisops.local")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def probe_payment_service(repo_dir: Path | None = None) -> dict[str, Any]:
    """Execute isolated health & invoice probes against payment-service without exposing host secrets."""
    from aegisops.core.config import get_settings
    from aegisops.sandbox.runner import SandboxVerifierService

    target = repo_dir or REPO_DIR
    return SandboxVerifierService(get_settings()).probe_payment_service(target)
