"""Live Phase 6 checks: exact NUMERIC round trip, append-only scoring tables, Cypher validity."""

from __future__ import annotations

import asyncio
import uuid
from decimal import Decimal
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from neo4j import AsyncGraphDatabase
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from db import neo4j_repo
from risk.expected_risk import RiskFactors, expected_risk

pytestmark = pytest.mark.integration
BACKEND = Path(__file__).resolve().parents[2]
D = Decimal


def _upgrade(dsn: str) -> None:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", dsn)
    command.upgrade(cfg, "head")


async def _insert_score(dsn: str, run_id: str, value: Decimal) -> Decimal:
    engine = create_async_engine(dsn)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO scan_runs (id, target_scope, mode, policy_hash) "
                    "VALUES (:id, 'labbank.local', 'A', repeat('a', 64))"
                ),
                {"id": run_id},
            )
            await conn.execute(
                text(
                    "INSERT INTO score_records (run_id, finding_ref, kind, identifier, status, "
                    "p_threat, exposure, ai_applicability, p_reach, cvss_be, b_blast, "
                    "expected_risk, expected_risk_without_ai, shown_risk, rules_version, "
                    "rules_sha256, bia_version) VALUES (:run, 'f', 'CVE', 'CVE-1', 'Open', "
                    "0.002, 1, 1, 1, 9.8, 0.25, :r, :r, 1, '1.0.0', repeat('b', 64), 'v1')"
                ),
                {"run": run_id, "r": value},
            )
        async with engine.connect() as conn:
            stored = await conn.scalar(
                text("SELECT expected_risk FROM score_records WHERE run_id = :run"),
                {"run": run_id},
            )
        return Decimal(stored)
    finally:
        await engine.dispose()


def test_expected_risk_round_trips_through_numeric_without_loss(
    disposable_postgres_dsn: str,
) -> None:
    _upgrade(disposable_postgres_dsn)
    factors = RiskFactors(
        p_threat=D("0.00200"),
        exposure=D(1),
        ai_applicability=D(1),
        cvss_be=D("9.8"),
        b_blast=D("0.25"),
    )
    value = expected_risk(factors)
    assert value == D("0.049")
    odd = D("12.345678901234567890123456789")  # more digits than any binary float keeps
    assert asyncio.run(_insert_score(disposable_postgres_dsn, str(uuid.uuid4()), value)) == value
    assert asyncio.run(_insert_score(disposable_postgres_dsn, str(uuid.uuid4()), odd)) == odd


async def _mutate(dsn: str, sql: str) -> None:
    engine = create_async_engine(dsn)
    try:
        async with engine.begin() as conn:
            await conn.execute(text(sql))
    finally:
        await engine.dispose()


_SEED = {
    "score_records": None,  # filled in by test_expected_risk_round_trips_through_numeric
    "bia_snapshots": "INSERT INTO bia_snapshots (run_id, version) "
    "SELECT id, 'v' FROM scan_runs WHERE id NOT IN (SELECT run_id FROM bia_snapshots) LIMIT 1",
    "vex_events": "INSERT INTO vex_events (dedup_key, state, justification, actor) "
    "VALUES ('k', 'not_affected', 'component not loaded', 'analyst')",
    "finding_status_events": "INSERT INTO finding_status_events (dedup_key, status, actor) "
    "VALUES ('k', 'OPEN', 'analyst')",
    "webhook_deliveries": "INSERT INTO webhook_deliveries (event_type, target_host, "
    "payload_sha256, status) VALUES ('snapshot_diff', 'sim-webhook', repeat('c', 64), 'SENT')",
}


@pytest.mark.parametrize("table", list(_SEED))
def test_phase6_tables_reject_update_delete_and_truncate(
    disposable_postgres_dsn: str, table: str
) -> None:
    _upgrade(disposable_postgres_dsn)
    run_id = str(uuid.uuid4())
    asyncio.run(_insert_score(disposable_postgres_dsn, run_id, D("1")))  # a run and a score row
    if _SEED[table]:
        asyncio.run(_mutate(disposable_postgres_dsn, _SEED[table]))  # type: ignore[arg-type]
    for statement in (
        f"DELETE FROM {table}",  # noqa: S608 - fixed table names from _SEED
        f"UPDATE {table} SET created_at = now()"  # noqa: S608
        if table != "score_records"
        else "UPDATE score_records SET shown_risk = 0",
        f"TRUNCATE {table}",
    ):
        with pytest.raises(DBAPIError, match="immutable"):
            asyncio.run(_mutate(disposable_postgres_dsn, statement))


def test_score_range_checks_reject_out_of_range_values(disposable_postgres_dsn: str) -> None:
    _upgrade(disposable_postgres_dsn)
    with pytest.raises(DBAPIError):
        asyncio.run(_insert_score(disposable_postgres_dsn, str(uuid.uuid4()), D("100.5")))


async def test_graph_cypher_is_valid_on_the_real_neo4j(
    neo4j_uri: str, neo4j_auth: tuple[str, str]
) -> None:
    driver = AsyncGraphDatabase.driver(neo4j_uri, auth=neo4j_auth)
    try:
        async with driver.session() as session:
            for query, params in (
                (neo4j_repo.READ_GRAPH, {"types": list(neo4j_repo.GRAPH_EDGE_TYPES), "limit": 5}),
                (
                    neo4j_repo.READ_ATTACK_PATH,
                    {"label": "Asset", "key": "fqdn", "value": "payments.labbank.local"},
                ),
            ):
                result = await session.run(f"EXPLAIN {query}", params)
                summary = await result.consume()
                assert summary.plan is not None
    finally:
        await driver.close()


async def _runs(dsn: str, scope: str) -> dict[str, uuid.UUID]:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from db.risk_repo import RiskRepository

    engine = create_async_engine(dsn)
    try:
        ids = {name: uuid.uuid4() for name in ("old", "partial", "current")}
        rows = [("old", "COMPLETED", 3), ("partial", "PARTIAL", 2), ("current", "COMPLETED", 1)]
        async with engine.begin() as conn:
            for name, status, hours_ago in rows:
                await conn.execute(
                    text(
                        "INSERT INTO scan_runs (id, target_scope, mode, policy_hash, status, "
                        "started_at) VALUES (:id, :scope, 'A', repeat('a', 64), :status, "
                        "now() - make_interval(hours => :h) + interval '10 hours')"
                    ),
                    {"id": ids[name], "scope": scope, "status": status, "h": hours_ago},
                )
        repo = RiskRepository(async_sessionmaker(engine, expire_on_commit=False))
        previous = await repo.previous_run(ids["current"])
        assert previous == ids["old"], "a partial run must never be the diff baseline"
        return ids
    finally:
        await engine.dispose()


def test_the_diff_baseline_is_the_last_completed_run_not_a_partial_one(
    disposable_postgres_dsn: str,
) -> None:
    _upgrade(disposable_postgres_dsn)
    asyncio.run(_runs(disposable_postgres_dsn, f"baseline-{uuid.uuid4().hex[:8]}"))
