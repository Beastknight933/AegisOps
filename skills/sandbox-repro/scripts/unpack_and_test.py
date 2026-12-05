#!/usr/bin/env python3
"""Safely unpack payment-service bundle from git-deploy-mcp inside sandbox via Code Mode."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
from pathlib import Path
import posixpath
import shutil
import subprocess
import sys
import tarfile

MAX_TAR_MEMBERS = 2_000
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
ALLOWED_CHILD_ENV_KEYS = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "LANG", "LC_ALL")


def safe_extract_bundle_bytes(tar_bytes: bytes, dest_parent: Path) -> Path:
    """Validate tar members against traversal/symlinks/hooks/zip-bombs and unpack cleanly."""
    if not tar_bytes:
        raise ValueError("Empty repository bundle archive")

    dest_root = dest_parent.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    target = dest_root / "payment-service"
    if target.exists():
        shutil.rmtree(target)

    safe_members: list[tarfile.TarInfo] = []
    total_size = 0
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_TAR_MEMBERS:
            raise ValueError(f"Archive exceeds {MAX_TAR_MEMBERS} member limit ({len(members)})")

        for member in members:
            norm = posixpath.normpath(member.name.replace("\\", "/"))
            parts = Path(norm).parts
            if (
                norm.startswith("/")
                or ".." in parts
                or member.issym()
                or member.islnk()
                or member.isdev()
                or member.isfifo()
            ):
                raise ValueError(f"Unsafe tar member rejected: {member.name!r}")
            if parts and parts[0] != "payment-service":
                raise ValueError(f"Unexpected root entry in repo bundle: {member.name!r}")
            if "/.git/hooks" in f"/{norm}" or norm.endswith(".git/hooks"):
                continue

            total_size += max(0, member.size)
            if total_size > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("Archive uncompressed size exceeds 25 MB safety limit")
            safe_members.append(member)

        tar.extractall(dest_root, members=safe_members, filter="data")

    return target


async def unpack_repo(dest_parent: Path = Path("/tmp")) -> Path:
    from mcp_client import call_tool  # provided inside TrueForge sandbox Code Mode

    raw = await call_tool("git-deploy-mcp", "export_repo_bundle", body={"service": "payment-service"})
    if isinstance(raw, str):
        payload = json.loads(raw)
    elif isinstance(raw, dict) and "payload_base64" in raw:
        payload = raw
    elif isinstance(raw, dict) and isinstance(raw.get("text"), str):
        payload = json.loads(raw["text"])
    else:
        raise RuntimeError(f"Unexpected export_repo_bundle response shape: {type(raw)}")

    tar_bytes = base64.b64decode(payload["payload_base64"])
    return safe_extract_bundle_bytes(tar_bytes, dest_parent)


def _sanitized_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k in ALLOWED_CHILD_ENV_KEYS}


def main() -> None:
    dest_parent = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp")
    repo = asyncio.run(unpack_repo(dest_parent))
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=repo,
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    print(f"Unpacked {repo} (pytest exit={proc.returncode})")
    print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
