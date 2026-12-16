"""Writing Phase 3 results to PostgreSQL (immutable snapshots) and Neo4j (graph).

Row construction is pure (``*_rows`` functions) so it is unit-tested without a
database; :class:`DiscoveryStore` performs the writes. Every row carries
evidence and a confidence, and only human-readable names (FQDNs, API names,
product names) leave this module.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from adapters.base import AssetRecord
from db.models import ApiProtocol as DbApiProtocol
from db.models import ApiSnapshot, AssetSnapshot, ScanMode, ScanRun, ScanStatus, TechDetection
from db.neo4j_repo import Neo4jRepository
from intel.models import ApiInventoryItem, Attribution, Evidence, InfraProfile, TechFinding


def evidence_json(evidence: Sequence[Evidence]) -> dict[str, Any]:
    return {"items": [e.model_dump(mode="json", exclude_none=True) for e in evidence]}


def _canonical_hash(payload: Mapping[str, Any]) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def asset_rows(
    run_id: uuid.UUID,
    profiles: Sequence[InfraProfile],
    attributions: Sequence[Attribution],
    cmdb: Sequence[AssetRecord],
) -> list[AssetSnapshot]:
    """One snapshot per discovered host plus every CMDB asset not seen externally."""
    by_attr = {a.fqdn: a for a in attributions}
    by_cmdb = {a.fqdn: a for a in cmdb}
    rows: list[AssetSnapshot] = []
    seen: set[str] = set()
    for profile in profiles:
        attribution = by_attr.get(profile.fqdn)
        record = by_cmdb.get(profile.fqdn)
        first_ip = profile.ips[0] if profile.ips else None
        infra = profile.model_dump(mode="json", exclude={"fqdn", "evidence"}, exclude_none=True)
        evidence = list(profile.evidence)
        if attribution is not None:
            evidence += [s.evidence for s in attribution.signals]
        rows.append(
            AssetSnapshot(
                run_id=run_id,
                fqdn=profile.fqdn,
                ip=first_ip.address if first_ip else (record.ip_address if record else None),
                asn=first_ip.asn.number if first_ip and first_ip.asn else None,
                environment=record.environment.value if record and record.environment else None,
                env_confidence=1.0 if record and record.environment else None,
                env_tier="cmdb_declared" if record and record.environment else None,
                is_shadow=bool(attribution and attribution.is_shadow),
                attribution_source=(
                    "cmdb" if record else (attribution.primary_source if attribution else None)
                ),
                attribution_confidence=attribution.confidence if attribution else None,
                internet_facing=True,
                infra=infra,
                evidence=evidence_json(evidence),
                raw_hash=_canonical_hash({"fqdn": profile.fqdn, **infra}),
            )
        )
        seen.add(profile.fqdn)
    for record in cmdb:
        if record.fqdn in seen:
            continue
        rows.append(
            AssetSnapshot(
                run_id=run_id,
                fqdn=record.fqdn,
                ip=record.ip_address,
                environment=record.environment.value if record.environment else None,
                env_confidence=1.0 if record.environment else None,
                env_tier="cmdb_declared" if record.environment else None,
                is_shadow=False,
                attribution_source="cmdb",
                attribution_confidence=1.0,
                internet_facing=record.internet_facing,
                infra={},
                evidence=evidence_json(
                    [
                        Evidence(
                            source="cmdb",
                            kind="configuration_item",
                            value=record.fqdn,
                            reference=record.application,
                        )
                    ]
                ),
                raw_hash=_canonical_hash({"fqdn": record.fqdn, "cmdb": record.contract_view()}),
            )
        )
    return rows


def tech_rows(run_id: uuid.UUID, findings: Sequence[TechFinding]) -> list[TechDetection]:
    return [
        TechDetection(
            run_id=run_id,
            asset_fqdn=f.fqdn,
            category=f.category.value,
            product=f.product,
            version=f.version,
            confidence=f.confidence,
            source_layer=f.source_layer,
            evidence={
                **evidence_json(f.evidence),
                **({"vulnerable_hint": f.vulnerable_hint} if f.vulnerable_hint else {}),
            },
        )
        for f in findings
    ]


def api_rows(run_id: uuid.UUID, items: Sequence[ApiInventoryItem]) -> list[ApiSnapshot]:
    return [
        ApiSnapshot(
            run_id=run_id,
            asset_fqdn=item.asset_fqdn,
            protocol=DbApiProtocol(item.protocol.value),
            base_path=item.base_path,
            version=item.version,
            auth_type=item.auth_type,
            exposure=item.exposure,
            is_documented=item.is_documented,
            is_shadow=item.is_shadow,
            spec_diff=(
                {"operations": [f"{o.method} {o.path}" for o in item.operations]}
                if item.operations
                else None
            ),
            name=item.name,
            confidence=item.confidence,
            evidence=evidence_json(item.evidence),
        )
        for item in items
    ]


class DiscoveryStore:
    """Persists one discovery run. Writes are append-only on the snapshot tables."""

    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession], graph: Neo4jRepository
    ) -> None:
        self._sessions = session_factory
        self._graph = graph

    async def start_run(self, *, target_scope: str, mode: str, policy_hash: str) -> uuid.UUID:
        run = ScanRun(
            target_scope=target_scope,
            mode=ScanMode(mode),
            policy_hash=policy_hash,
            status=ScanStatus.RUNNING.value,
        )
        async with self._sessions() as session, session.begin():
            session.add(run)
            await session.flush()
            return run.id

    async def finish_run(
        self, run_id: uuid.UUID, *, status: ScanStatus, summary: Mapping[str, Any]
    ) -> None:
        async with self._sessions() as session, session.begin():
            await session.execute(
                update(ScanRun)
                .where(ScanRun.id == run_id)
                .values(status=status.value, summary=dict(summary), completed_at=datetime.now(UTC))
            )

    async def save_assets(
        self,
        run_id: uuid.UUID,
        profiles: Sequence[InfraProfile],
        attributions: Sequence[Attribution],
        cmdb: Sequence[AssetRecord],
    ) -> int:
        rows = asset_rows(run_id, profiles, attributions, cmdb)
        async with self._sessions() as session, session.begin():
            session.add_all(rows)
        run = str(run_id)
        by_attr = {a.fqdn: a for a in attributions}
        by_cmdb = {a.fqdn: a for a in cmdb}
        for row in rows:
            attribution = by_attr.get(row.fqdn)
            await self._graph.upsert_asset(
                run_id=run,
                fqdn=row.fqdn,
                is_shadow=row.is_shadow,
                internet_facing=row.internet_facing,
                environment=row.environment,
                env_confidence=row.env_confidence,
                attribution_source=row.attribution_source,
                attribution_confidence=row.attribution_confidence,
            )
            record = by_cmdb.get(row.fqdn)
            business_unit = (record.business_unit if record else None) or (
                attribution.business_unit if attribution else None
            )
            if business_unit:
                await self._graph.link_business_unit_asset(
                    run_id=run, business_unit=business_unit, fqdn=row.fqdn
                )
        for profile in profiles:
            cert = profile.certificates[0] if profile.certificates else None
            await self._graph.set_asset_edge(
                run_id=run,
                fqdn=profile.fqdn,
                cdn=profile.cdn,
                waf=profile.waf,
                cloud_provider=profile.cloud_provider,
                dns_security=(
                    profile.dns_security.model_dump(mode="json", exclude_none=True)
                    if profile.dns_security
                    else None
                ),
                tls_issuer=cert.issuer if cert else None,
                tls_not_after=cert.not_after.isoformat() if cert and cert.not_after else None,
            )
            for ip in profile.ips:
                await self._graph.link_asset_ip(
                    run_id=run,
                    fqdn=profile.fqdn,
                    address=ip.address,
                    ip_version=ipaddress.ip_address(ip.address).version,
                    record_type="A" if ip.version == 4 else "AAAA",
                )
                if ip.asn is not None:
                    await self._graph.link_ip_asn(
                        run_id=run,
                        address=ip.address,
                        asn=ip.asn.number,
                        org=ip.asn.org,
                        cloud_provider=ip.cloud_provider,
                    )
        return len(rows)

    async def save_tech(self, run_id: uuid.UUID, findings: Sequence[TechFinding]) -> int:
        async with self._sessions() as session, session.begin():
            session.add_all(tech_rows(run_id, findings))
        for f in findings:
            await self._graph.link_asset_tech(
                run_id=str(run_id),
                fqdn=f.fqdn,
                product=f.product,
                version=f.version,
                category=f.category.value,
                confidence=f.confidence,
                source_layer=f.source_layer,
                evidence=evidence_json(f.evidence),
            )
        return len(findings)

    async def save_apis(self, run_id: uuid.UUID, items: Sequence[ApiInventoryItem]) -> int:
        async with self._sessions() as session, session.begin():
            session.add_all(api_rows(run_id, items))
        for item in items:
            await self._graph.upsert_api(
                run_id=str(run_id),
                fqdn=item.asset_fqdn,
                name=item.name,
                protocol=item.protocol.value,
                base_path=item.base_path,
                version=item.version,
                auth_type=item.auth_type,
                exposure=item.exposure,
                is_documented=item.is_documented,
                is_shadow=item.is_shadow,
            )
        return len(items)
