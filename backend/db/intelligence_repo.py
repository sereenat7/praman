"""Append-only persistence and analyst status transitions for Phase 5 intelligence."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from adapters.intelligence import IntelCollection, VendorSource
from db.models import (
    ThreatLeadRow,
    ThreatLeadStatusEvent,
    VendorAdvisoryRow,
    VendorAdvisoryStatusEvent,
    VendorSnapshot,
)
from intel.third_party import AdvisoryStatus, LeadStatus, ThreatLead, VendorAdvisory

SYSTEM_ACTOR = "praman-worker"


def _vendor_values(run_id: uuid.UUID, vendor: VendorSource) -> dict[str, object]:
    return {
        "run_id": run_id,
        "name": vendor.name,
        "criticality": vendor.criticality.value,
        "aliases": {"items": list(vendor.aliases)},
    }


def _lead_values(run_id: uuid.UUID, lead: ThreatLead) -> dict[str, object]:
    return {
        "run_id": run_id,
        "dedup_key": lead.dedup_key,
        "lead_type": lead.lead_type,
        "source": lead.source,
        "source_ref": lead.source_ref,
        "matched_term": lead.matched_term,
        "observed_at": lead.observed_at,
        "collected_at": lead.collected_at,
        "confidence": lead.confidence,
        "status": lead.status.value,
        "duplicate_count": lead.duplicate_count,
        "evidence_excerpt": lead.evidence_excerpt,
        "secret_fingerprint": lead.secret_fingerprint,
        "duplicate_sources": {"items": list(lead.duplicate_sources)},
    }


def _advisory_values(run_id: uuid.UUID, advisory: VendorAdvisory) -> dict[str, object]:
    return {
        "run_id": run_id,
        "dedup_key": advisory.dedup_key,
        "advisory_id": advisory.advisory_id,
        "vendor": advisory.vendor,
        "vendor_criticality": advisory.vendor_criticality.value,
        "title": advisory.title,
        "summary": advisory.summary,
        "source": advisory.source,
        "source_ref": advisory.source_ref,
        "published_at": advisory.published_at,
        "collected_at": advisory.collected_at,
        "cve_ids": {"items": list(advisory.cve_ids)},
        "affected_products": {"items": list(advisory.affected_products)},
        "fixed_versions": {"items": list(advisory.fixed_versions)},
        "signature_valid": advisory.signature_valid,
        "hash_valid": advisory.hash_valid,
        "status": advisory.status.value,
    }


class IntelligenceRepository:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def persist(
        self, run_id: uuid.UUID, collection: IntelCollection
    ) -> dict[str, int | float]:
        lead_count = advisory_count = vendor_count = 0
        async with self._sessions() as session, session.begin():
            for vendor in collection.vendors:
                exists = await session.scalar(
                    select(VendorSnapshot).where(
                        VendorSnapshot.run_id == run_id,
                        VendorSnapshot.name == vendor.name,
                    )
                )
                if exists is None:
                    session.add(VendorSnapshot(**_vendor_values(run_id, vendor)))
                    vendor_count += 1

            for lead in collection.leads:
                exists = await session.scalar(
                    select(ThreatLeadRow).where(
                        ThreatLeadRow.run_id == run_id,
                        ThreatLeadRow.dedup_key == lead.dedup_key,
                    )
                )
                if exists is not None:
                    continue
                lead_row = ThreatLeadRow(**_lead_values(run_id, lead))
                session.add(lead_row)
                await session.flush()
                session.add(
                    ThreatLeadStatusEvent(
                        lead_id=lead_row.id,
                        previous_status=None,
                        status=lead.status.value,
                        actor=SYSTEM_ACTOR,
                        note="Initial intelligence observation",
                    )
                )
                lead_count += 1

            for advisory in collection.advisories:
                exists = await session.scalar(
                    select(VendorAdvisoryRow).where(
                        VendorAdvisoryRow.run_id == run_id,
                        VendorAdvisoryRow.dedup_key == advisory.dedup_key,
                    )
                )
                if exists is not None:
                    continue
                advisory_row = VendorAdvisoryRow(**_advisory_values(run_id, advisory))
                session.add(advisory_row)
                await session.flush()
                session.add(
                    VendorAdvisoryStatusEvent(
                        advisory_id=advisory_row.id,
                        previous_status=None,
                        status=advisory.status.value,
                        actor=SYSTEM_ACTOR,
                        note="Initial vendor advisory observation",
                    )
                )
                advisory_count += 1
        return {
            "leads": lead_count,
            "advisories": advisory_count,
            "vendors": vendor_count,
            "duplicate_rate": collection.duplicate_rate,
        }

    async def decide_lead(
        self, lead_id: uuid.UUID, status: LeadStatus, *, actor: str, note: str | None = None
    ) -> None:
        if not actor.strip() or actor == SYSTEM_ACTOR:
            raise ValueError("lead decisions require a human analyst identity")
        if status is LeadStatus.LEAD_UNCORROBORATED:
            raise ValueError("analysts may corroborate or dismiss a lead, not reset it")
        async with self._sessions() as session, session.begin():
            lead = await session.scalar(select(ThreatLeadRow).where(ThreatLeadRow.id == lead_id))
            if lead is None:
                raise LookupError("threat lead does not exist")
            current = await self._latest_lead_status(session, lead_id, lead.status)
            if current != LeadStatus.LEAD_UNCORROBORATED.value:
                raise ValueError("only uncorroborated leads can receive an analyst decision")
            session.add(
                ThreatLeadStatusEvent(
                    lead_id=lead_id,
                    previous_status=current,
                    status=status.value,
                    actor=actor,
                    note=note,
                )
            )

    async def transition_advisory(
        self,
        advisory_id: uuid.UUID,
        status: AdvisoryStatus,
        *,
        actor: str,
        note: str | None = None,
    ) -> None:
        if not actor.strip() or actor == SYSTEM_ACTOR:
            raise ValueError("advisory transitions require a human analyst identity")
        async with self._sessions() as session, session.begin():
            advisory = await session.scalar(
                select(VendorAdvisoryRow).where(VendorAdvisoryRow.id == advisory_id)
            )
            if advisory is None:
                raise LookupError("vendor advisory does not exist")
            current = await self._latest_advisory_status(session, advisory_id, advisory.status)
            if status.value == current:
                raise ValueError("vendor advisory is already in that status")
            session.add(
                VendorAdvisoryStatusEvent(
                    advisory_id=advisory_id,
                    previous_status=current,
                    status=status.value,
                    actor=actor,
                    note=note,
                )
            )

    @staticmethod
    async def _latest_lead_status(session: AsyncSession, lead_id: uuid.UUID, fallback: str) -> str:
        event = await session.scalar(
            select(ThreatLeadStatusEvent)
            .where(ThreatLeadStatusEvent.lead_id == lead_id)
            .order_by(ThreatLeadStatusEvent.created_at.desc(), ThreatLeadStatusEvent.id.desc())
            .limit(1)
        )
        return event.status if event is not None else fallback

    @staticmethod
    async def _latest_advisory_status(
        session: AsyncSession, advisory_id: uuid.UUID, fallback: str
    ) -> str:
        event = await session.scalar(
            select(VendorAdvisoryStatusEvent)
            .where(VendorAdvisoryStatusEvent.advisory_id == advisory_id)
            .order_by(
                VendorAdvisoryStatusEvent.created_at.desc(),
                VendorAdvisoryStatusEvent.id.desc(),
            )
            .limit(1)
        )
        return event.status if event is not None else fallback
