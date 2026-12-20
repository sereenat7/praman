from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest

from adapters.intelligence import IntelCollection, VendorSource
from db.intelligence_repo import IntelligenceRepository
from db.models import ThreatLeadRow, ThreatLeadStatusEvent, VendorAdvisoryRow
from intel.third_party import (
    AdvisoryStatus,
    LeadStatus,
    ThreatLead,
    VendorAdvisory,
    VendorCriticality,
)

NOW = datetime(2026, 12, 18, tzinfo=UTC)


class FakeSession:
    def __init__(self, scalar_results: list[object | None] | None = None) -> None:
        self.added: list[object] = []
        self.scalar_results = scalar_results or []

    async def __aenter__(self) -> FakeSession:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    @asynccontextmanager
    async def begin(self) -> AsyncIterator[None]:
        yield

    async def scalar(self, _statement: object) -> object | None:
        return self.scalar_results.pop(0) if self.scalar_results else None

    def add(self, row: object) -> None:
        self.added.append(row)

    async def flush(self) -> None:
        for row in self.added:
            if isinstance(row, (ThreatLeadRow, VendorAdvisoryRow)) and row.id is None:
                row.id = uuid.uuid4()


def _collection() -> IntelCollection:
    lead = ThreatLead(
        dedup_key="a" * 64,
        lead_type="public_code_secret",
        source="trufflehog",
        source_ref="https://github.com/example/repo",
        matched_term="au.bank.in",
        observed_at=NOW,
        collected_at=NOW,
        confidence=0.55,
        status=LeadStatus.LEAD_UNCORROBORATED,
        evidence_excerpt="synthetic redacted fixture",
    )
    advisory = VendorAdvisory(
        dedup_key="b" * 64,
        advisory_id="ADV-1",
        vendor="Example Vendor",
        vendor_criticality=VendorCriticality.HIGH,
        title="Synthetic advisory",
        source="csaf",
        source_ref="https://vendor.example.test/advisory.json",
        collected_at=NOW,
        status=AdvisoryStatus.OPEN,
    )
    return IntelCollection(
        leads=(lead,),
        advisories=(advisory,),
        vendors=(VendorSource(name="Example Vendor", criticality=VendorCriticality.HIGH),),
        duplicate_rate=0.0,
    )


async def test_persistence_is_retry_safe_and_creates_initial_status_events() -> None:
    session = FakeSession()
    repo = IntelligenceRepository(cast(Any, lambda: session))

    first = await repo.persist(uuid.uuid4(), _collection())

    assert first == {
        "leads": 1,
        "advisories": 1,
        "vendors": 1,
        "duplicate_rate": 0.0,
    }
    assert len(session.added) == 5

    retry = FakeSession(
        [
            SimpleNamespace(),
            SimpleNamespace(),
            SimpleNamespace(),
        ]
    )
    retry_repo = IntelligenceRepository(cast(Any, lambda: retry))
    repeated = await retry_repo.persist(uuid.uuid4(), _collection())
    assert repeated["leads"] == repeated["advisories"] == repeated["vendors"] == 0
    assert retry.added == []


async def test_lead_decision_appends_human_status_event() -> None:
    lead_id = uuid.uuid4()
    lead = SimpleNamespace(id=lead_id, status=LeadStatus.LEAD_UNCORROBORATED.value)
    latest = SimpleNamespace(status=LeadStatus.LEAD_UNCORROBORATED.value)
    session = FakeSession([lead, latest])
    repo = IntelligenceRepository(cast(Any, lambda: session))

    await repo.decide_lead(
        lead_id,
        LeadStatus.CORROBORATED,
        actor="analyst@example.test",
        note="Independent evidence reviewed",
    )

    event = cast(ThreatLeadStatusEvent, session.added[0])
    assert event.previous_status == LeadStatus.LEAD_UNCORROBORATED.value
    assert event.status == LeadStatus.CORROBORATED.value
    assert event.actor == "analyst@example.test"


async def test_system_cannot_corroborate_a_lead() -> None:
    repo = IntelligenceRepository(cast(Any, lambda: FakeSession()))
    with pytest.raises(ValueError, match="human analyst"):
        await repo.decide_lead(
            uuid.uuid4(),
            LeadStatus.CORROBORATED,
            actor="praman-worker",
        )
