"""Async SQLAlchemy 2.x engine factory, session lifecycle, and DB readiness probe."""

from __future__ import annotations

from collections.abc import AsyncIterator
import logging
import time

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from aegisops.core.config import Settings

logger = logging.getLogger(__name__)


class DatabaseManager:
    """Owns the AsyncEngine and async_sessionmaker for Supabase PostgreSQL."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.engine: AsyncEngine = create_async_engine(
            settings.async_database_url,
            echo=False,
            pool_pre_ping=True,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            connect_args=settings.database_connect_args(),
        )
        self.session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self.engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )

    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield a request-scoped AsyncSession with automatic commit/rollback."""
        async with self.session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def close(self) -> None:
        """Dispose connection pool cleanly on application shutdown."""
        await self.engine.dispose()


async def check_database_health(
    db: DatabaseManager, *, expected_schema: str = "aegisops"
) -> tuple[bool, float, str | None]:
    """Verify PostgreSQL connectivity and verify target schema exists."""
    start = time.perf_counter()
    try:
        async with db.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
            schema_exists = await conn.scalar(
                text(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = :schema)"
                ),
                {"schema": expected_schema},
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            if not schema_exists:
                return False, elapsed_ms, f"Schema '{expected_schema}' not migrated yet"
            return True, elapsed_ms, None
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        logger.warning("Database health check failed: %s", exc)
        return False, elapsed_ms, type(exc).__name__
