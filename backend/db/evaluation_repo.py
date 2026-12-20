"""Persist and read evaluation reports (append-only ``evaluation_runs``)."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from db.models import EvaluationRun


async def persist_report(dsn: str, report: dict[str, Any], text: str) -> uuid.UUID:
    """Store ``report`` (``text`` is its canonical JSON). The same report is stored once."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    engine = create_async_engine(dsn)
    try:
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        async with sessions() as session, session.begin():
            existing = await session.scalar(
                select(EvaluationRun.id).where(EvaluationRun.report_sha256 == digest)
            )
            if existing is not None:
                return existing
            row = EvaluationRun(
                dataset_version=report["dataset"]["version"],
                dataset_sha256=report["dataset"]["sha256"],
                seed=report["dataset"]["seed"],
                split=report["dataset"]["split"],
                rules_version=report["rules"]["version"],
                rules_sha256=report["rules"]["sha256"],
                llm_mode=report["llm_mode"],
                report=report,
                report_sha256=digest,
            )
            session.add(row)
            await session.flush()
            return row.id
    finally:
        await engine.dispose()


async def latest_report(sessions: async_sessionmaker[AsyncSession]) -> dict[str, Any] | None:
    async with sessions() as session:
        row = await session.scalar(
            select(EvaluationRun).order_by(EvaluationRun.created_at.desc()).limit(1)
        )
        return None if row is None else row.report
