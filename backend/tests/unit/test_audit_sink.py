"""PostgresAuditSink maps gate events to audit_logs rows in their own transaction."""

from __future__ import annotations

from types import TracebackType
from typing import Any, cast

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from db.audit import PostgresAuditSink
from db.models import AuditLog
from workers.policy_gate import PolicyAuditEvent


class _Txn:
    def __init__(self, session: _FakeSession) -> None:
        self._session = session

    async def __aenter__(self) -> None:
        self._session.began = True

    async def __aexit__(
        self, et: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        self._session.committed = et is None


class _FakeSession:
    def __init__(self) -> None:
        self.added: list[Any] = []
        self.began = False
        self.committed = False

    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(
        self, et: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        return None

    def begin(self) -> _Txn:
        return _Txn(self)

    def add(self, obj: Any) -> None:
        self.added.append(obj)


async def test_event_is_written_and_committed() -> None:
    session = _FakeSession()
    factory = cast(async_sessionmaker[AsyncSession], lambda: session)
    sink = PostgresAuditSink(factory)
    await sink.record(
        PolicyAuditEvent(
            actor="temporal-worker",
            role="system",
            action="policy.nuclei.deny",
            resource="au.bank.in",
            details={"violation": "PASSIVE_ONLY_TARGET"},
        )
    )
    assert session.began
    assert session.committed
    (row,) = session.added
    assert isinstance(row, AuditLog)
    assert row.action == "policy.nuclei.deny"
    assert row.policy_enforced is True
    assert row.details == {"violation": "PASSIVE_ONLY_TARGET"}
