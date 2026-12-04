#!/usr/bin/env python3
"""Unpack payment-service bundle from git-deploy-mcp inside TrueForge sandbox via Code Mode."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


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

    target = dest_parent / "payment-service"
    if target.exists():
        shutil.rmtree(target)

    tar_bytes = base64.b64decode(payload["payload_base64"])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
        tar.extractall(dest_parent)

    return target


def main() -> None:
    dest_parent = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp")
    repo = asyncio.run(unpack_repo(dest_parent))
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    print(f"Unpacked {repo} (pytest exit={proc.returncode})")
    print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
