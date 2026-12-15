"""Async SQLAlchemy engine/session factory bound to ``POSTGRES_DSN``."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)


def create_engine(dsn: str, *, echo: bool = False) -> AsyncEngine:
    """Create the platform's async engine (``postgresql+asyncpg://`` DSN)."""
    if not dsn.startswith("postgresql+asyncpg://"):
        raise ValueError("POSTGRES_DSN must use the postgresql+asyncpg driver")
    return create_async_engine(dsn, echo=echo, pool_pre_ping=True)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)
