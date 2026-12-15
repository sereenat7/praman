"""Append-only audit ledger writer used by the TARGET_POLICY gate and API layer."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from db.models import AuditLog
from workers.policy_gate import PolicyAuditEvent


class PostgresAuditSink:
    """Writes :class:`PolicyAuditEvent` rows to ``audit_logs`` in their own transaction.

    Each event commits independently so that a denied action is recorded even
    when the surrounding workflow step fails and rolls back.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def record(self, event: PolicyAuditEvent) -> None:
        async with self._session_factory() as session, session.begin():
            session.add(
                AuditLog(
                    actor=event.actor,
                    role=event.role,
                    action=event.action,
                    resource=event.resource,
                    policy_enforced=event.policy_enforced,
                    details=dict(event.details),
                )
            )
