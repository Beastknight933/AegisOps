"""Stage A PostgreSQL 17 & Alembic integration tests.

Requires a live PostgreSQL instance (Docker Postgres 17 or Supabase Cloud).
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import subprocess
import sys

import httpx
import pytest
from sqlalchemy import text

from aegisops.api.app import create_app
from aegisops.core.config import Settings
from aegisops.database.session import DatabaseManager

_ROOT_DIR = Path(__file__).resolve().parents[2]


async def _can_connect(cfg: Settings) -> bool:
    db = DatabaseManager(cfg)
    try:
        async with db.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_alembic_migrations_and_readyz_against_postgres(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = Settings(aegisops_env="test")
    if not await _can_connect(cfg):
        pytest.fail(
            f"Live PostgreSQL unreachable at {cfg.alembic_database_url.split('@')[-1]} — "
            "start Docker Postgres (`docker compose up -d postgres`) or configure Supabase DATABASE_URL."
        )

    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=_ROOT_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"alembic upgrade head failed:\n{proc.stdout}\n{proc.stderr}"

    check_proc = subprocess.run(
        [sys.executable, "-m", "alembic", "check"],
        cwd=_ROOT_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    assert check_proc.returncode == 0, f"alembic check failed:\n{check_proc.stdout}\n{check_proc.stderr}"

    db = DatabaseManager(cfg)
    try:
        async with db.engine.connect() as conn:
            rows = (
                await conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = :schema ORDER BY table_name"
                    ),
                    {"schema": cfg.database_schema},
                )
            ).scalars().all()
        assert "incidents" in rows
        assert "approval_decisions" in rows
        assert "alembic_version" in rows
        assert len([r for r in rows if r != "alembic_version"]) == 15
    finally:
        await db.close()

    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_ready = await client.get("/readyz")
            assert r_ready.status_code == 200
            assert r_ready.json()["ready"] is True
            assert r_ready.json()["database"]["status"] == "ok"
            assert r_ready.json()["schema_ready"]["status"] == "ok"
