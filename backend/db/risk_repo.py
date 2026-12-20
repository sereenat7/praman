"""PostgreSQL access for Phase 6: scoring inputs, score records, snapshots, diffs, webhooks.

Everything written here is append-only (the tables reject UPDATE/DELETE). Retried activities
are made idempotent by checking before inserting, never by updating.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from db.models import (
    ApiSnapshot,
    AssetSnapshot,
    BiaSnapshotRow,
    EnvironmentClassification,
    Finding,
    ScanRun,
    ScoreRecordRow,
    SnapshotDiff,
    TechDetection,
    ThreatLeadRow,
    ThreatLeadStatusEvent,
    VendorAdvisoryRow,
    VendorAdvisoryStatusEvent,
    VendorSnapshot,
    VexEvent,
    WebhookDelivery,
)
from db.models import ChangeType as DbChangeType
from risk.bia import Bia
from risk.scoring import FindingInput, ScoreRecord, is_prod
from snapshots.diff import DiffRecord, EntityType, Snapshot
from snapshots.webhook import DeliveryResult


@dataclass(frozen=True)
class ScoringData:
    findings: list[FindingInput]
    assets: list[str]
    internet_facing: dict[str, bool | None]
    environments: dict[str, tuple[str, Decimal, list[str]]]
    """fqdn -> (label, confidence, top-two labels) from the classifier, else the CMDB label."""
    started_at: datetime


INVENTORY_CONFIDENCE = 0.95
"""Environment confidence at or above which the inventory's label is trusted over the classifier."""


def _decimal(value: Any) -> Decimal | None:
    return None if value is None else Decimal(str(value))


class RiskRepository:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    # -- scoring inputs ---------------------------------------------------------------------
    async def load_scoring_data(self, run_id: uuid.UUID) -> ScoringData:
        async with self._sessions() as session:
            run = await session.get(ScanRun, run_id)
            if run is None:
                raise LookupError(f"scan run {run_id} does not exist")
            assets = (
                await session.execute(
                    select(
                        AssetSnapshot.fqdn,
                        AssetSnapshot.internet_facing,
                        AssetSnapshot.environment,
                        AssetSnapshot.env_confidence,
                    )
                    .where(AssetSnapshot.run_id == run_id)
                    .order_by(AssetSnapshot.fqdn)
                )
            ).all()
            classes = (
                await session.execute(
                    select(
                        EnvironmentClassification.asset_fqdn,
                        EnvironmentClassification.environment,
                        EnvironmentClassification.confidence,
                        EnvironmentClassification.details,
                    ).where(EnvironmentClassification.run_id == run_id)
                )
            ).all()
            vex = await self._latest_vex(session)
            rows = (
                (
                    await session.execute(
                        select(Finding).where(Finding.run_id == run_id).order_by(Finding.dedup_key)
                    )
                )
                .scalars()
                .all()
            )
            known = {a.fqdn for a in assets}
            environments: dict[str, tuple[str, Decimal, list[str]]] = {}
            for fqdn, label, confidence, details in classes:
                top = [t["label"] for t in (details or {}).get("top2", []) if "label" in t]
                environments[fqdn] = (label, Decimal(str(confidence)), top or [label])
            # The inventory's own environment (confidence >= 0.95, e.g. a CMDB entry) wins over
            # the classifier, which exists to fill the gaps the inventory leaves.
            for a in assets:
                if a.environment and (a.env_confidence or 0) >= INVENTORY_CONFIDENCE:
                    environments[a.fqdn] = (a.environment, Decimal(1), [a.environment])
                elif a.environment and a.fqdn not in environments:
                    environments[a.fqdn] = (
                        a.environment,
                        Decimal(str(a.env_confidence or 0)),
                        [a.environment],
                    )
            findings = [self._to_input(row, known, vex) for row in rows]
            return ScoringData(
                findings=findings,
                assets=[a.fqdn for a in assets],
                internet_facing={a.fqdn: bool(a.internet_facing) for a in assets},
                environments=environments,
                started_at=run.started_at,
            )

    async def _latest_vex(self, session: AsyncSession) -> dict[str, VexEvent]:
        latest = (
            select(VexEvent.dedup_key, func.max(VexEvent.created_at).label("at"))
            .group_by(VexEvent.dedup_key)
            .subquery()
        )
        events = (
            (
                await session.execute(
                    select(VexEvent).join(
                        latest,
                        (VexEvent.dedup_key == latest.c.dedup_key)
                        & (VexEvent.created_at == latest.c.at),
                    )
                )
            )
            .scalars()
            .all()
        )
        return {event.dedup_key: event for event in events}

    @staticmethod
    def _to_input(row: Finding, known: set[str], vex: dict[str, VexEvent]) -> FindingInput:
        evidence = row.evidence or {}
        event = vex.get(row.dedup_key)
        details = dict(evidence.get("details") or {})
        if evidence.get("severity"):
            details.setdefault("severity", evidence["severity"])
        return FindingInput(
            ref=row.dedup_key,
            kind=row.kind,
            identifier=row.identifier,
            asset=row.asset_name if row.asset_name in known else None,
            in_kev=bool(row.in_kev),
            epss=_decimal(row.epss),
            cvss_vector=row.cvss_vector,
            cvss_base=_decimal(row.cvss_base),
            ai_applicability=_decimal(row.ai_applicability_probability),
            vex_state=event.state if event else None,
            vex_accepted=event is not None,
            flags=tuple(evidence.get("flags") or ()),
            confidence=Decimal(str(row.primary_confidence)),
            details=details,
        )

    # -- score records ----------------------------------------------------------------------
    async def persist_bia(self, run_id: uuid.UUID, bia: Bia) -> bool:
        async with self._sessions() as session, session.begin():
            exists = await session.scalar(
                select(func.count())
                .select_from(BiaSnapshotRow)
                .where(BiaSnapshotRow.run_id == run_id)
            )
            if exists:
                return False
            session.add(
                BiaSnapshotRow(
                    run_id=run_id, version=bia.version, document=bia.model_dump(mode="json")
                )
            )
            return True

    async def persist_scores(
        self, run_id: uuid.UUID, records: Sequence[ScoreRecord], *, force: bool = False
    ) -> int:
        """Append score records; ``force`` skips the retry-idempotency check (a rescore)."""
        if not records:
            return 0
        first = records[0]
        async with self._sessions() as session, session.begin():
            existing = await session.scalar(
                select(func.count())
                .select_from(ScoreRecordRow)
                .where(
                    ScoreRecordRow.run_id == run_id,
                    ScoreRecordRow.rules_sha256 == first.rules_sha256,
                    ScoreRecordRow.bia_version == first.bia_version,
                )
            )
            if existing and existing >= len(records) and not force:
                return 0
            for record in records:
                session.add(
                    ScoreRecordRow(
                        run_id=run_id,
                        finding_ref=record.finding_ref,
                        kind=record.kind,
                        identifier=record.identifier,
                        asset_name=record.asset,
                        status=record.status.value,
                        tier=record.tier.value if record.tier else None,
                        exploitation=record.exploitation.value if record.exploitation else None,
                        automatable=record.automatable.value if record.automatable else None,
                        technical_impact=(
                            record.technical_impact.value if record.technical_impact else None
                        ),
                        mission_well_being=(
                            record.mission_well_being.value if record.mission_well_being else None
                        ),
                        decision_sources=record.decision_sources,
                        p_threat=record.p_threat,
                        exposure=record.exposure,
                        ai_applicability=record.ai_applicability,
                        p_reach=record.p_reach,
                        cvss_be=record.cvss_be,
                        b_blast=record.b_blast,
                        expected_risk=record.expected_risk,
                        expected_risk_without_ai=record.expected_risk_without_ai,
                        shown_risk=record.shown_risk,
                        flags=list(record.flags),
                        targets=list(record.targets),
                        attack_path=[s.model_dump(mode="json") for s in record.attack_path],
                        in_kev=record.in_kev,
                        epss=record.epss,
                        rules_version=record.rules_version,
                        rules_sha256=record.rules_sha256,
                        bia_version=record.bia_version,
                    )
                )
            return len(records)

    # -- snapshots and diffs -----------------------------------------------------------------
    async def previous_run(self, run_id: uuid.UUID) -> uuid.UUID | None:
        async with self._sessions() as session:
            run = await session.get(ScanRun, run_id)
            if run is None:
                return None
            return await session.scalar(
                select(ScanRun.id)
                .where(
                    ScanRun.target_scope == run.target_scope,
                    ScanRun.started_at < run.started_at,
                    # A partial run is missing data, so it is never a diff baseline.
                    ScanRun.status == "COMPLETED",
                    ScanRun.id != run_id,
                )
                .order_by(ScanRun.started_at.desc())
                .limit(1)
            )

    async def latest_run_id(self) -> uuid.UUID | None:
        async with self._sessions() as session:
            return await session.scalar(
                select(ScanRun.id)
                .where(ScanRun.status.in_(("COMPLETED", "PARTIAL")))
                .order_by((ScanRun.status == "COMPLETED").desc(), ScanRun.started_at.desc())
                .limit(1)
            )

    async def load_bia(self, run_id: uuid.UUID) -> Bia | None:
        async with self._sessions() as session:
            row = await session.scalar(
                select(BiaSnapshotRow).where(BiaSnapshotRow.run_id == run_id)
            )
            return None if row is None else Bia.model_validate(row.document)

    async def run_label(self, run_id: uuid.UUID) -> str:
        async with self._sessions() as session:
            run = await session.get(ScanRun, run_id)
            return run.started_at.strftime("%Y-%m-%d %H:%M UTC") if run else "unknown run"

    async def snapshot(self, run_id: uuid.UUID) -> Snapshot:
        async with self._sessions() as session:
            entities: dict[EntityType, dict[str, dict[str, Any]]] = {t: {} for t in EntityType}
            for a in (
                await session.execute(select(AssetSnapshot).where(AssetSnapshot.run_id == run_id))
            ).scalars():
                entities[EntityType.ASSET][a.fqdn] = {
                    "environment": a.environment,
                    "internet_facing": a.internet_facing,
                    "is_shadow": a.is_shadow,
                }
            for p in (
                await session.execute(select(ApiSnapshot).where(ApiSnapshot.run_id == run_id))
            ).scalars():
                entities[EntityType.API][f"{p.asset_fqdn} {p.base_path}"] = {
                    "protocol": p.protocol.value,
                    "version": p.version,
                    "auth_type": p.auth_type,
                    "is_documented": p.is_documented,
                    "is_shadow": p.is_shadow,
                }
            for t in (
                await session.execute(select(TechDetection).where(TechDetection.run_id == run_id))
            ).scalars():
                entities[EntityType.TECHNOLOGY][f"{t.asset_fqdn}: {t.product}"] = {
                    "version": t.version
                }
            scores = await self.latest_scores(session, run_id)
            for f in (
                await session.execute(select(Finding).where(Finding.run_id == run_id))
            ).scalars():
                score = scores.get(f.dedup_key)
                entities[EntityType.FINDING][f.dedup_key] = {
                    "identifier": f.identifier,
                    "tier": score.tier if score else None,
                    "status": score.status if score else None,
                    "expected_risk": score.expected_risk if score else None,
                }
            for v in (
                await session.execute(select(VendorSnapshot).where(VendorSnapshot.run_id == run_id))
            ).scalars():
                entities[EntityType.THIRD_PARTY][v.name] = {"criticality": v.criticality}
            lead_status = await self._latest_status(
                session, ThreatLeadStatusEvent.lead_id, ThreatLeadStatusEvent
            )
            for lead in (
                await session.execute(select(ThreatLeadRow).where(ThreatLeadRow.run_id == run_id))
            ).scalars():
                entities[EntityType.LEAD][lead.dedup_key] = {
                    "lead_type": lead.lead_type,
                    "status": lead_status.get(lead.id, lead.status),
                }
            adv_status = await self._latest_status(
                session, VendorAdvisoryStatusEvent.advisory_id, VendorAdvisoryStatusEvent
            )
            for adv in (
                await session.execute(
                    select(VendorAdvisoryRow).where(VendorAdvisoryRow.run_id == run_id)
                )
            ).scalars():
                entities[EntityType.VENDOR_ADVISORY][adv.dedup_key] = {
                    "vendor": adv.vendor,
                    "title": adv.title,
                    "status": adv_status.get(adv.id, adv.status),
                }
            return Snapshot(entities)

    @staticmethod
    async def latest_scores(session: AsyncSession, run_id: uuid.UUID) -> dict[str, ScoreRecordRow]:
        latest = (
            select(ScoreRecordRow.finding_ref, func.max(ScoreRecordRow.scored_at).label("at"))
            .where(ScoreRecordRow.run_id == run_id)
            .group_by(ScoreRecordRow.finding_ref)
            .subquery()
        )
        rows = (
            (
                await session.execute(
                    select(ScoreRecordRow)
                    .join(
                        latest,
                        (ScoreRecordRow.finding_ref == latest.c.finding_ref)
                        & (ScoreRecordRow.scored_at == latest.c.at),
                    )
                    .where(ScoreRecordRow.run_id == run_id)
                )
            )
            .scalars()
            .all()
        )
        return {row.finding_ref: row for row in rows}

    @staticmethod
    async def _latest_status(session: AsyncSession, key_column: Any, model: Any) -> dict[Any, str]:
        latest = (
            select(key_column.label("key"), func.max(model.created_at).label("at"))
            .group_by(key_column)
            .subquery()
        )
        rows = (
            await session.execute(
                select(key_column, model.status).join(
                    latest, (key_column == latest.c.key) & (model.created_at == latest.c.at)
                )
            )
        ).all()
        return {key: status for key, status in rows}

    async def persist_diffs(
        self, previous: uuid.UUID | None, current: uuid.UUID, records: Sequence[DiffRecord]
    ) -> int:
        if not records:
            return 0
        async with self._sessions() as session, session.begin():
            existing = await session.scalar(
                select(func.count())
                .select_from(SnapshotDiff)
                .where(SnapshotDiff.curr_run_id == current, SnapshotDiff.prev_run_id == previous)
            )
            if existing:
                return 0
            for record in records:
                session.add(
                    SnapshotDiff(
                        prev_run_id=previous,
                        curr_run_id=current,
                        entity_type=record.entity_type.value,
                        change_type=DbChangeType(record.change_type.value),
                        summary=record.summary,
                    )
                )
            return len(records)

    async def record_webhook(
        self, run_id: uuid.UUID, event_type: str, result: DeliveryResult
    ) -> None:
        async with self._sessions() as session, session.begin():
            session.add(
                WebhookDelivery(
                    run_id=run_id,
                    event_type=event_type,
                    target_host=result.target_host,
                    payload_sha256=result.payload_sha256,
                    status=result.status,
                    http_status=result.http_status,
                    detail=result.detail,
                )
            )


def prod_assets(data: ScoringData, floor: Decimal) -> frozenset[str]:
    """Assets that count as Prod for ``B_blast`` (Risk Scoring.md section 2)."""
    return frozenset(
        fqdn
        for fqdn, (label, confidence, top_two) in data.environments.items()
        if is_prod(label, confidence, top_two, floor)
    )
