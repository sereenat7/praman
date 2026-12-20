"""Live PostgreSQL (throwaway database): migrations round-trip and the ledger is append-only."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

pytestmark = pytest.mark.integration
BACKEND = Path(__file__).resolve().parents[2]


def _alembic(dsn: str) -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", dsn)
    return cfg


def test_upgrade_downgrade_upgrade_round_trip(disposable_postgres_dsn: str) -> None:
    cfg = _alembic(disposable_postgres_dsn)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


async def _exec(dsn: str, sql: str, params: dict[str, object] | None = None) -> None:
    engine = create_async_engine(dsn)
    try:
        async with engine.begin() as conn:
            await conn.execute(text(sql), params or {})
    finally:
        await engine.dispose()


def test_audit_logs_reject_update_delete_truncate(disposable_postgres_dsn: str) -> None:
    command.upgrade(_alembic(disposable_postgres_dsn), "head")
    row_id = str(uuid.uuid4())
    asyncio.run(
        _exec(
            disposable_postgres_dsn,
            "INSERT INTO audit_logs (id, actor, role, action, resource, policy_enforced) "
            "VALUES (:id, 'it', 'system', 'policy.nuclei.deny', 'au.bank.in', true)",
            {"id": row_id},
        )
    )
    for statement in (
        "UPDATE audit_logs SET action = 'tampered' WHERE id = :id",
        "DELETE FROM audit_logs WHERE id = :id",
        "TRUNCATE audit_logs",
    ):
        with pytest.raises(DBAPIError, match="immutable ledger"):
            asyncio.run(_exec(disposable_postgres_dsn, statement, {"id": row_id}))


def test_scan_runs_enforce_policy_hash_and_no_delete(disposable_postgres_dsn: str) -> None:
    command.upgrade(_alembic(disposable_postgres_dsn), "head")
    with pytest.raises(IntegrityError):
        asyncio.run(
            _exec(
                disposable_postgres_dsn,
                "INSERT INTO scan_runs (target_scope, mode, policy_hash) "
                "VALUES ('au.bank.in', 'A', 'short')",
            )
        )
    run_id = str(uuid.uuid4())
    asyncio.run(
        _exec(
            disposable_postgres_dsn,
            "INSERT INTO scan_runs (id, target_scope, mode, policy_hash) "
            "VALUES (:id, 'au.bank.in', 'A', repeat('a', 64))",
            {"id": run_id},
        )
    )
    with pytest.raises(DBAPIError, match="immutable ledger"):
        asyncio.run(
            _exec(disposable_postgres_dsn, "DELETE FROM scan_runs WHERE id = :id", {"id": run_id})
        )
