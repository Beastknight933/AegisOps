"""Async Alembic environment targeting the isolated `aegisops` PostgreSQL schema."""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from aegisops.core.config import get_settings
from aegisops.models import Base  # noqa: F401 — imports all 15 ORM models

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _include_name(name: str | None, type_: str, parent_names: dict) -> bool:
    """Only reflect the isolated AegisOps schema during Alembic autogenerate/check."""
    if type_ == "schema":
        return name == get_settings().database_schema
    return True


def _include_object(
    object_, name: str | None, type_: str, reflected: bool, compare_to
) -> bool:
    """Restrict Alembic autogenerate strictly to AegisOps's dedicated schema."""
    if type_ == "table":
        return getattr(object_, "schema", None) == get_settings().database_schema
    return True


def run_migrations_offline() -> None:
    """Emit SQL scripts without a live DB connection."""
    settings = get_settings()
    context.configure(
        url=settings.alembic_database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        include_schemas=True,
        include_name=_include_name,
        include_object=_include_object,
        version_table_schema=settings.database_schema,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    settings = get_settings()
    schema = settings.database_schema
    schema_exists = connection.scalar(
        text(
            "SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = :schema)"
        ),
        {"schema": schema},
    )
    if not schema_exists:
        connection.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{schema}"'))
        connection.commit()

    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_schemas=True,
        include_name=_include_name,
        include_object=_include_object,
        version_table_schema=schema,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Connect with asyncpg (supporting Supabase SSL) and execute migrations."""
    settings = get_settings()
    connectable = create_async_engine(
        settings.async_migration_database_url,
        pool_pre_ping=True,
        connect_args=settings.database_connect_args(),
    )
    try:
        async with connectable.connect() as connection:
            await connection.run_sync(do_run_migrations)
    finally:
        await connectable.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
