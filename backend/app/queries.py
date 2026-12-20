"""Read-side queries for the API. Every function returns plain, id-free dictionaries.

Each reads from the latest completed or partial run unless told otherwise. Human-readable
names (FQDNs, API paths, dedup keys, vendor and advisory ids) identify everything.
"""

from __future__ import annotations

import csv
import io
import re
import uuid
from collections import Counter
from collections.abc import Sequence
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from db.models import (
    ApiSnapshot,
    AssetSnapshot,
    AuditLog,
    Finding,
    FindingStatusEvent,
    RemediationGuidance,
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
)
from db.risk_repo import RiskRepository
from risk.expected_risk import raw_display
from risk.types import TIER_RANK, Tier

INVENTORY_TYPES = ("assets", "apis", "infra", "vulns", "third_parties", "shadow")
CRITICALITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def conf(value: float | Decimal | None) -> str | None:
    """Confidence with exactly two decimals (``0.00-1.00``)."""
    return None if value is None else f"{Decimal(str(value)):.2f}"


async def latest_run(session: AsyncSession) -> ScanRun | None:
    return await session.scalar(
        select(ScanRun)
        .where(ScanRun.status.in_(("COMPLETED", "PARTIAL")))
        .order_by((ScanRun.status == "COMPLETED").desc(), ScanRun.started_at.desc())
        .limit(1)
    )


def run_ref(run: ScanRun) -> str:
    return run.started_at.strftime("%Y-%m-%dT%H:%M:%SZ")


_UUID = re.compile(
    r"\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE
)


def shorten_ids(text: str | None) -> str | None:
    """Show a source artifact's long id as its first eight characters (``0b96ce7f…``).

    Raw evidence may point at log request ids; the full UUID form never leaves the API
    (CLAUDE.md hard never 3), but the short form still lets an auditor find the record.
    """
    return None if text is None else _UUID.sub(lambda m: f"{m.group(1)}…", text)


def evidence_items(blob: dict[str, Any] | None) -> list[dict[str, Any]]:
    out = []
    for item in (blob or {}).get("items", []):
        if isinstance(item, dict):
            out.append(
                {
                    "source": str(item.get("source", "")),
                    "kind": str(item.get("kind", "")),
                    "value": shorten_ids(str(item.get("value", ""))) or "",
                    "reference": shorten_ids(item.get("reference")),
                    "observed_at": item.get("observed_at"),
                }
            )
    return out


def score_view(row: ScoreRecordRow) -> dict[str, Any]:
    flags = list(row.flags or [])
    zero_reason = None
    if Decimal(row.expected_risk) == 0:
        zero_reason = (
            "Suppressed" if row.status == "Suppressed"
            else "Resolved" if row.status == "Resolved"
            else "no Prod reach" if "no_prod_reach" in flags
            else "not scored" if "not_scored" in flags
            else "zero exposure"
        )  # fmt: skip
    return {
        "status": row.status,
        "tier": row.tier,
        "shown_risk": row.shown_risk,
        "raw_risk": raw_display(Decimal(row.expected_risk)),
        "risk_without_ai": raw_display(Decimal(row.expected_risk_without_ai)),
        "ai_discounted": "ai_discounted" in flags,
        "zero_reason": zero_reason,
        "flags": flags,
        "factors": {
            "p_threat": format(Decimal(row.p_threat), "f"),
            "exposure": format(Decimal(row.exposure), "f"),
            "ai_applicability": format(Decimal(row.ai_applicability), "f"),
            "p_reach": format(Decimal(row.p_reach), "f"),
            "cvss_be": format(Decimal(row.cvss_be), "f"),
            "b_blast": format(Decimal(row.b_blast), "f"),
        },
        "decision": {
            "exploitation": row.exploitation,
            "automatable": row.automatable,
            "technical_impact": row.technical_impact,
            "mission_well_being": row.mission_well_being,
            "sources": dict(row.decision_sources or {}),
        },
        "targets": list(row.targets or []),
        "attack_path": [
            {
                "src": s["src"],
                "dst": s["dst"],
                "kind": s["kind"],
                "confidence": str(s["confidence"]),
                "evidence": s["evidence"],
            }
            for s in (row.attack_path or [])
        ],
        "rules_version": row.rules_version,
        "rules_sha256": row.rules_sha256,
        "bia_version": row.bia_version,
        "scored_at": row.scored_at,
    }


def badges(row: Finding) -> dict[str, Any]:
    details = (row.evidence or {}).get("details", {})
    flags = (row.evidence or {}).get("flags", [])
    malicious = None
    if row.kind == "MALICIOUS_PACKAGE":
        malicious = {"label": "Malicious", "source": "OSSF", "id": row.identifier}
    elif row.kind == "GUARDDOG_HEURISTIC":
        malicious = {"label": "Heuristic", "source": "GuardDog", "id": row.identifier}
    license_badge = None
    if row.kind == "LICENSE_VIOLATION":
        license_badge = {
            "spdx": details.get("license") or row.identifier,
            "policy": str(
                details.get("policy_result") or details.get("violation_state") or "Review"
            ),
        }
    return {
        "malicious": malicious,
        "license": license_badge,
        "backport_suspected": "backport_suspected" in flags,
        "vex_draft": (row.evidence or {}).get("vex_draft") is not None,
    }


async def vulns_page(
    session: AsyncSession,
    run: ScanRun,
    *,
    q: str | None,
    kind: str | None,
    tier: str | None,
    kev_only: bool,
    limit: int,
    offset: int,
) -> tuple[int, list[dict[str, Any]]]:
    scores = await RiskRepository.latest_scores(session, run.id)
    rows = (await session.execute(select(Finding).where(Finding.run_id == run.id))).scalars().all()
    out: list[dict[str, Any]] = []
    for f in rows:
        score = scores.get(f.dedup_key)
        record = {
            "finding_ref": f.dedup_key,
            "kind": f.kind,
            "identifier": f.identifier,
            "asset": f.asset_name,
            "component": f.component_purl or f.component_name,
            "confidence": conf(f.primary_confidence),
            "primary_source": f.primary_source,
            "duplicates": f.duplicate_count - 1,
            "in_kev": bool(f.in_kev),
            "epss": None if f.epss is None else format(Decimal(f.epss), "f"),
            "tier": score.tier if score else None,
            "status": score.status if score else "Unscored",
            "shown_risk": score.shown_risk if score else None,
            "raw_risk": raw_display(Decimal(score.expected_risk)) if score else None,
            "ai_discounted": bool(score and "ai_discounted" in (score.flags or [])),
            "badges": badges(f),
            "evidence": evidence_items(f.evidence)[:3],
        }
        if kind and f.kind != kind:
            continue
        if tier and record["tier"] != tier and record["status"] != tier:
            continue
        if kev_only and not f.in_kev:
            continue
        if q and q.lower() not in f"{f.dedup_key} {f.identifier} {f.asset_name}".lower():
            continue
        out.append(record)
    out.sort(
        key=lambda r: (
            0 if r["tier"] else 1,
            TIER_RANK[Tier(r["tier"])] if r["tier"] else 9,
            -(Decimal(r["raw_risk"]) if r["raw_risk"] else Decimal(0)),
            0 if r["in_kev"] else 1,
            r["finding_ref"],
        )
    )
    return len(out), out[offset : offset + limit]


async def inventory_page(
    session: AsyncSession,
    run: ScanRun,
    kind: str,
    *,
    q: str | None,
    environment: str | None,
    tier: str | None,
    finding_kind: str | None,
    kev_only: bool,
    limit: int,
    offset: int,
) -> tuple[list[str], int, list[dict[str, Any]]]:
    if kind == "vulns":
        total, found = await vulns_page(
            session,
            run,
            q=q,
            kind=finding_kind,
            tier=tier,
            kev_only=kev_only,
            limit=limit,
            offset=offset,
        )
        cols = ["finding_ref", "kind", "asset", "tier", "shown_risk", "raw_risk", "confidence"]
        return cols, total, found
    scores = await RiskRepository.latest_scores(session, run.id)
    worst: dict[str, tuple[int, ScoreRecordRow]] = {}
    for s in scores.values():
        if s.tier and s.asset_name:
            rank = TIER_RANK[Tier(s.tier)]
            if s.asset_name not in worst or rank < worst[s.asset_name][0]:
                worst[s.asset_name] = (rank, s)
    techs = Counter(
        t
        for (t,) in (
            await session.execute(
                select(TechDetection.asset_fqdn).where(TechDetection.run_id == run.id)
            )
        ).all()
    )
    rows: list[dict[str, Any]] = []
    if kind in {"assets", "infra", "shadow"}:
        assets = (
            (
                await session.execute(
                    select(AssetSnapshot)
                    .where(AssetSnapshot.run_id == run.id)
                    .order_by(AssetSnapshot.fqdn)
                )
            )
            .scalars()
            .all()
        )
        for a in assets:
            if kind == "shadow" and not a.is_shadow:
                continue
            if environment and a.environment != environment:
                continue
            top = worst.get(a.fqdn)
            base = {
                "name": a.fqdn,
                "environment": a.environment,
                "internet_facing": a.internet_facing,
                "confidence": conf(a.env_confidence),
                "is_shadow": a.is_shadow,
                "top_tier": top[1].tier if top else None,
                "top_risk": top[1].shown_risk if top else None,
                "evidence": evidence_items(a.evidence),
            }
            if kind == "infra":
                infra = a.infra or {}
                base = {
                    "name": a.fqdn,
                    "ips": [i.get("address") for i in infra.get("ips", [])],
                    "asn": a.asn,
                    "cnames": infra.get("cnames", []),
                    "certificates": len(infra.get("certificates", [])),
                    "technologies": techs.get(a.fqdn, 0),
                    "confidence": conf(a.attribution_confidence),
                    "evidence": evidence_items(a.evidence),
                }
            if kind == "shadow":
                base["type"] = "asset"
            rows.append(base)
    if kind in {"apis", "shadow"}:
        apis = (
            (
                await session.execute(
                    select(ApiSnapshot)
                    .where(ApiSnapshot.run_id == run.id)
                    .order_by(ApiSnapshot.asset_fqdn, ApiSnapshot.base_path)
                )
            )
            .scalars()
            .all()
        )
        for p in apis:
            if kind == "shadow" and not p.is_shadow:
                continue
            rows.append(
                {
                    "name": p.name or p.base_path,
                    "asset": p.asset_fqdn,
                    "protocol": p.protocol.value,
                    "base_path": p.base_path,
                    "version": p.version,
                    "auth_type": p.auth_type,
                    "exposure": p.exposure,
                    "is_documented": p.is_documented,
                    "is_shadow": p.is_shadow,
                    "confidence": conf(p.confidence),
                    "evidence": evidence_items(p.evidence),
                    **({"type": "api"} if kind == "shadow" else {}),
                }
            )
    if kind == "third_parties":
        advisories = Counter(
            v
            for (v,) in (
                await session.execute(
                    select(VendorAdvisoryRow.vendor).where(VendorAdvisoryRow.run_id == run.id)
                )
            ).all()
        )
        vendors = (
            (await session.execute(select(VendorSnapshot).where(VendorSnapshot.run_id == run.id)))
            .scalars()
            .all()
        )
        rows = [
            {
                "name": v.name,
                "criticality": v.criticality,
                "aliases": list((v.aliases or {}).get("items", v.aliases or [])),
                "advisories": advisories.get(v.name, 0),
                "confidence": "1.00",
            }
            for v in sorted(vendors, key=lambda v: (CRITICALITY_RANK[v.criticality], v.name))
        ]
    if q:
        rows = [r for r in rows if q.lower() in str(r.get("name", "")).lower()]
    columns = list(rows[0]) if rows else ["name"]
    return columns, len(rows), rows[offset : offset + limit]


def to_csv(columns: Sequence[str], rows: Sequence[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for row in rows:
        writer.writerow(
            [
                "; ".join(map(str, v)) if isinstance(v, list)
                else "" if v is None else str(v) if not isinstance(v, dict) else str(sorted(v))
                for v in (row.get(c) for c in columns)
            ]
        )  # fmt: skip
    return buffer.getvalue()


async def finding_by_ref(session: AsyncSession, run_id: uuid.UUID, ref: str) -> Finding | None:
    return await session.scalar(
        select(Finding).where(Finding.run_id == run_id, Finding.dedup_key == ref)
    )


async def history(session: AsyncSession, model: Any, ref: str) -> list[dict[str, Any]]:
    rows = (
        (
            await session.execute(
                select(model).where(model.dedup_key == ref).order_by(model.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    return [
        {
            "state": getattr(r, "state", None) or getattr(r, "status", ""),
            "actor": r.actor,
            "note": getattr(r, "justification", None) or getattr(r, "note", None),
            "at": r.created_at,
        }
        for r in rows
    ]


async def finding_detail(session: AsyncSession, run: ScanRun, ref: str) -> dict[str, Any] | None:
    row = await finding_by_ref(session, run.id, ref)
    if row is None:
        return None
    scores = await RiskRepository.latest_scores(session, run.id)
    score = scores.get(ref)
    guidance = await session.scalar(
        select(RemediationGuidance).where(RemediationGuidance.finding_id == row.id)
    )
    items = evidence_items(row.evidence)
    primary = items[:1]
    return {
        "finding_ref": row.dedup_key,
        "kind": row.kind,
        "identifier": row.identifier,
        "title": (row.evidence or {}).get("title") or row.identifier,
        "asset": row.asset_name,
        "component": row.component_purl or row.component_name,
        "confidence": conf(row.primary_confidence),
        "primary_source": row.primary_source,
        "duplicate_count": row.duplicate_count - 1,
        "sources": sorted((row.sources or {}).keys()),
        "primary_evidence": primary,
        "duplicate_evidence": items[1:],
        "cvss_vector": row.cvss_vector,
        "epss": None if row.epss is None else format(Decimal(row.epss), "f"),
        "in_kev": bool(row.in_kev),
        "ai_applicability": (
            None
            if row.ai_applicability_probability is None
            else format(Decimal(row.ai_applicability_probability), "f")
        ),
        "ai_justification": row.ai_justification,
        "vex_draft": (row.evidence or {}).get("vex_draft"),
        "vex_history": await history(session, VexEvent, ref),
        "status_history": await history(session, FindingStatusEvent, ref),
        "score": score_view(score) if score else None,
        "remediation": (
            {
                "recommended_version": guidance.recommended_version,
                "controls": list((guidance.compensating_controls or {}).get("controls", [])),
                "generated_by": guidance.generated_by,
                "model": guidance.model_id,
            }
            if guidance
            else None
        ),
        "badges": badges(row),
    }


async def lead_rows(session: AsyncSession, run: ScanRun) -> list[dict[str, Any]]:
    rows = (
        (await session.execute(select(ThreatLeadRow).where(ThreatLeadRow.run_id == run.id)))
        .scalars()
        .all()
    )
    out = []
    for lead in rows:
        event = await session.scalar(
            select(ThreatLeadStatusEvent)
            .where(ThreatLeadStatusEvent.lead_id == lead.id)
            .order_by(ThreatLeadStatusEvent.created_at.desc())
            .limit(1)
        )
        out.append(
            {
                "lead_ref": f"{lead.lead_type}::{lead.source}::{lead.dedup_key[:12]}",
                "lead_type": lead.lead_type,
                "source": lead.source,
                "matched_term": lead.matched_term,
                "observed_at": lead.observed_at,
                "collected_at": lead.collected_at,
                "confidence": conf(lead.confidence),
                "status": event.status if event else lead.status,
                "excerpt": lead.evidence_excerpt,
                "duplicates": lead.duplicate_count - 1,
            }
        )
    return sorted(out, key=lambda r: (r["status"] != "LEAD_UNCORROBORATED", r["lead_ref"]))


async def lead_id_for(session: AsyncSession, run: ScanRun, ref: str) -> uuid.UUID | None:
    parts = ref.split("::")
    if len(parts) != 3:
        return None
    lead_type, source, prefix = parts
    rows = (
        (
            await session.execute(
                select(ThreatLeadRow).where(
                    ThreatLeadRow.run_id == run.id,
                    ThreatLeadRow.lead_type == lead_type,
                    ThreatLeadRow.source == source,
                )
            )
        )
        .scalars()
        .all()
    )
    hits = [r for r in rows if r.dedup_key.startswith(prefix)]
    return hits[0].id if len(hits) == 1 else None


async def advisory_rows(session: AsyncSession, run: ScanRun) -> list[dict[str, Any]]:
    rows = (
        (await session.execute(select(VendorAdvisoryRow).where(VendorAdvisoryRow.run_id == run.id)))
        .scalars()
        .all()
    )
    out = []
    for adv in rows:
        events = (
            (
                await session.execute(
                    select(VendorAdvisoryStatusEvent)
                    .where(VendorAdvisoryStatusEvent.advisory_id == adv.id)
                    .order_by(VendorAdvisoryStatusEvent.created_at)
                )
            )
            .scalars()
            .all()
        )
        out.append(
            {
                "advisory_ref": f"{adv.vendor}::{adv.advisory_id}",
                "vendor": adv.vendor,
                "vendor_criticality": adv.vendor_criticality,
                "advisory_id": adv.advisory_id,
                "title": adv.title,
                "summary": adv.summary,
                "source": adv.source,
                "published_at": adv.published_at,
                "cves": list((adv.cve_ids or {}).get("items", [])),
                "affected_technologies": list((adv.affected_products or {}).get("items", [])),
                "signature_valid": adv.signature_valid,
                "status": events[-1].status if events else adv.status,
                "history": [
                    {
                        "state": e.status,
                        "actor": e.actor,
                        "note": e.note,
                        "at": e.created_at,
                    }
                    for e in events
                ],
                "confidence": "1.00" if adv.signature_valid and adv.hash_valid else "0.60",
            }
        )
    return sorted(
        out,
        key=lambda r: (
            CRITICALITY_RANK.get(r["vendor_criticality"], 9),
            r["vendor"],
            r["advisory_id"],
        ),
    )


async def advisory_id_for(session: AsyncSession, run: ScanRun, ref: str) -> uuid.UUID | None:
    vendor, sep, advisory_id = ref.partition("::")
    if not sep:
        return None
    return await session.scalar(
        select(VendorAdvisoryRow.id).where(
            VendorAdvisoryRow.run_id == run.id,
            VendorAdvisoryRow.vendor == vendor,
            VendorAdvisoryRow.advisory_id == advisory_id,
        )
    )


async def dashboard(session: AsyncSession, run: ScanRun) -> dict[str, Any]:
    scores = await RiskRepository.latest_scores(session, run.id)
    tiers: Counter[str] = Counter()
    for s in scores.values():
        if s.status != "Open":
            tiers[s.status] += 1
        elif s.tier:
            tiers[s.tier] += 1
    findings = (
        (await session.execute(select(Finding).where(Finding.run_id == run.id))).scalars().all()
    )
    envs = Counter(
        e or "Unclassified"
        for (e,) in (
            await session.execute(
                select(AssetSnapshot.environment).where(AssetSnapshot.run_id == run.id)
            )
        ).all()
    )
    leads = await lead_rows(session, run)
    advisories = await advisory_rows(session, run)
    by_criticality = Counter(a["vendor_criticality"] for a in advisories)
    trend = []
    runs = (
        (
            await session.execute(
                select(ScanRun)
                .where(ScanRun.status.in_(("COMPLETED", "PARTIAL")))
                .order_by(ScanRun.started_at.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    for r in reversed(runs):
        rows = (
            (await session.execute(select(ScoreRecordRow).where(ScoreRecordRow.run_id == r.id)))
            .scalars()
            .all()
        )
        latest: dict[str, ScoreRecordRow] = {}
        for row in sorted(rows, key=lambda x: x.scored_at):
            latest[row.finding_ref] = row
        values = [Decimal(x.expected_risk) for x in latest.values() if x.status == "Open"]
        trend.append(
            {
                "run": run_ref(r),
                "scored": len(latest),
                "total_risk": raw_display(sum(values, Decimal(0))),
                "max_risk": raw_display(max(values, default=Decimal(0))),
            }
        )
    diffs = (
        (
            await session.execute(
                select(SnapshotDiff)
                .where(SnapshotDiff.curr_run_id == run.id)
                .order_by(SnapshotDiff.created_at.desc())
                .limit(10)
            )
        )
        .scalars()
        .all()
    )
    return {
        "run": run_ref(run),
        "run_status": run.status,
        "tier_distribution": {
            name: tiers.get(name, 0)
            for name in ("Act", "Attend", "Track*", "Track", "Suppressed", "Resolved")
        },
        "risk_trend": trend,
        "kev_findings": sum(1 for f in findings if f.in_kev),
        "high_epss_findings": sum(
            1 for f in findings if f.epss is not None and Decimal(f.epss) >= Decimal("0.1")
        ),
        "environments": dict(sorted(envs.items())),
        "open_leads": sum(1 for lead in leads if lead["status"] == "LEAD_UNCORROBORATED"),
        "vendor_advisories_by_criticality": {
            k: by_criticality.get(k, 0) for k in ("critical", "high", "medium", "low")
        },
        "recent_diffs": [
            {
                "entity_type": d.entity_type,
                "change": d.change_type.value,
                "entity": d.summary.get("entity"),
            }
            for d in diffs
        ],
    }


async def diffs_for(session: AsyncSession, run: ScanRun) -> list[dict[str, Any]]:
    rows = (
        (
            await session.execute(
                select(SnapshotDiff)
                .where(SnapshotDiff.curr_run_id == run.id)
                .order_by(SnapshotDiff.entity_type, SnapshotDiff.change_type)
            )
        )
        .scalars()
        .all()
    )
    return [
        {"entity_type": d.entity_type, "change": d.change_type.value, **d.summary} for d in rows
    ]


async def resolve_run(session: AsyncSession, ref: str) -> ScanRun | None:
    if ref == "latest":
        return await latest_run(session)
    runs = (
        (await session.execute(select(ScanRun).order_by(ScanRun.started_at.desc()))).scalars().all()
    )
    return next((r for r in runs if run_ref(r) == ref), None)


async def audit_page(
    session: AsyncSession, *, limit: int, offset: int
) -> tuple[int, list[dict[str, Any]]]:
    total = await session.scalar(select(func.count()).select_from(AuditLog)) or 0
    rows = (
        (
            await session.execute(
                select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return total, [
        {
            "at": r.created_at,
            "actor": r.actor,
            "role": r.role,
            "action": r.action,
            "resource": r.resource,
            "policy_enforced": r.policy_enforced,
            "details": r.details,
        }
        for r in rows
    ]
