"""Neo4j graph repository: base schema and idempotent writes for the attack-surface graph.

Graph model (``docs/architecture.md`` section 3)::

    (:Asset)-[:RESOLVES_TO]->(:IP)-[:BELONGS_TO]->(:ASN)
    (:Asset)-[:EXPOSES_API]->(:API)
    (:Asset)-[:RUNS_TECH {confidence, evidence}]->(:Technology)
    (:Technology)-[:HAS_CVE {applicable, vex_status}]->(:CVE)
    (:Asset)-[:DEPENDS_ON {category}]->(:ThirdParty)
    (:ThirdParty)-[:HOSTS_OR_PROVIDES]->(:Technology)
    (:BusinessUnit)-[:OWNS]->(:Asset)

All statements are static strings with ``$parameters`` only — labels and
relationship types are never interpolated from input. Every write stamps
``first_seen_run`` / ``last_seen_run`` so the graph can be reconciled with the
PostgreSQL snapshot ledger.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Final, LiteralString

from neo4j import AsyncDriver, AsyncManagedTransaction

SCHEMA_STATEMENTS: Final[tuple[LiteralString, ...]] = (
    "CREATE CONSTRAINT asset_fqdn IF NOT EXISTS FOR (n:Asset) REQUIRE n.fqdn IS UNIQUE",
    "CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (n:IP) REQUIRE n.address IS UNIQUE",
    "CREATE CONSTRAINT asn_number IF NOT EXISTS FOR (n:ASN) REQUIRE n.number IS UNIQUE",
    "CREATE CONSTRAINT api_key IF NOT EXISTS FOR (n:API) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT technology_key IF NOT EXISTS FOR (n:Technology) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT cve_id IF NOT EXISTS FOR (n:CVE) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT third_party_name IF NOT EXISTS FOR (n:ThirdParty) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT vendor_advisory_key IF NOT EXISTS "
    "FOR (n:VendorAdvisory) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT business_unit_name IF NOT EXISTS "
    "FOR (n:BusinessUnit) REQUIRE n.name IS UNIQUE",
    "CREATE INDEX asset_environment IF NOT EXISTS FOR (n:Asset) ON (n.environment)",
    "CREATE INDEX asset_is_shadow IF NOT EXISTS FOR (n:Asset) ON (n.is_shadow)",
    "CREATE INDEX api_is_shadow IF NOT EXISTS FOR (n:API) ON (n.is_shadow)",
    "CREATE INDEX cve_in_kev IF NOT EXISTS FOR (n:CVE) ON (n.in_kev)",
    "CREATE INDEX technology_product IF NOT EXISTS FOR (n:Technology) ON (n.product)",
)

UPSERT_ASSET: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
SET a.last_seen_run = $run_id,
    a.environment = coalesce($environment, a.environment),
    a.env_confidence = coalesce($env_confidence, a.env_confidence),
    a.is_shadow = $is_shadow,
    a.attribution_source = coalesce($attribution_source, a.attribution_source),
    a.attribution_confidence = coalesce($attribution_confidence, a.attribution_confidence),
    a.internet_facing = $internet_facing
"""

SET_ASSET_EDGE: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
SET a.last_seen_run = $run_id,
    a.cdn = $cdn,
    a.waf = $waf,
    a.cloud_provider = $cloud_provider,
    a.dns_security = $dns_security,
    a.tls_issuer = $tls_issuer,
    a.tls_not_after = $tls_not_after
"""

LINK_ASSET_IP: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
MERGE (i:IP {address: $address})
ON CREATE SET i.first_seen_run = $run_id
SET i.last_seen_run = $run_id, i.version = $ip_version
MERGE (a)-[r:RESOLVES_TO]->(i)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id, r.record_type = $record_type
"""

LINK_IP_ASN: Final[LiteralString] = """
MERGE (i:IP {address: $address})
ON CREATE SET i.first_seen_run = $run_id
MERGE (n:ASN {number: $asn})
ON CREATE SET n.first_seen_run = $run_id
SET n.last_seen_run = $run_id,
    n.org = coalesce($org, n.org),
    n.cloud_provider = coalesce($cloud_provider, n.cloud_provider)
MERGE (i)-[r:BELONGS_TO]->(n)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""

UPSERT_API: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
MERGE (p:API {key: $key})
ON CREATE SET p.first_seen_run = $run_id
SET p.last_seen_run = $run_id,
    p.name = $name,
    p.protocol = $protocol,
    p.base_path = $base_path,
    p.version = $version,
    p.auth_type = $auth_type,
    p.exposure = $exposure,
    p.is_documented = $is_documented,
    p.is_shadow = $is_shadow
MERGE (a)-[r:EXPOSES_API]->(p)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""

LINK_ASSET_TECH: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
MERGE (t:Technology {key: $key})
ON CREATE SET t.first_seen_run = $run_id
SET t.last_seen_run = $run_id,
    t.product = $product,
    t.version = $version,
    t.category = $category
MERGE (a)-[r:RUNS_TECH]->(t)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id,
    r.confidence = $confidence,
    r.evidence = $evidence,
    r.source_layer = $source_layer
"""

LINK_TECH_CVE: Final[LiteralString] = """
MERGE (t:Technology {key: $tech_key})
ON CREATE SET t.first_seen_run = $run_id
MERGE (c:CVE {id: $cve_id})
ON CREATE SET c.first_seen_run = $run_id
SET c.last_seen_run = $run_id,
    c.cvss = $cvss,
    c.epss = $epss,
    c.in_kev = $in_kev
MERGE (t)-[r:HAS_CVE]->(c)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id,
    r.applicable = $applicable,
    r.vex_status = $vex_status
"""

LINK_ASSET_THIRD_PARTY: Final[LiteralString] = """
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
MERGE (v:ThirdParty {name: $name})
ON CREATE SET v.first_seen_run = $run_id
SET v.last_seen_run = $run_id
MERGE (a)-[r:DEPENDS_ON {category: $category}]->(v)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id,
    r.evidence = $evidence,
    r.confidence = $confidence
"""

UPSERT_THIRD_PARTY_VENDOR: Final[LiteralString] = """
MERGE (v:ThirdParty {name: $vendor})
ON CREATE SET v.first_seen_run = $run_id
SET v.last_seen_run = $run_id,
    v.business_criticality = $criticality
"""

LINK_THIRD_PARTY_TECH: Final[LiteralString] = """
MERGE (v:ThirdParty {name: $name})
ON CREATE SET v.first_seen_run = $run_id
MERGE (t:Technology {key: $tech_key})
ON CREATE SET t.first_seen_run = $run_id
MERGE (v)-[r:HOSTS_OR_PROVIDES]->(t)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""

UPSERT_VENDOR_INTEL: Final[LiteralString] = """
MERGE (v:ThirdParty {name: $vendor})
ON CREATE SET v.first_seen_run = $run_id
SET v.last_seen_run = $run_id,
    v.business_criticality = $criticality
WITH v
MERGE (a:VendorAdvisory {key: $key})
ON CREATE SET a.first_seen_run = $run_id,
              a.remediation_status = $status
SET a.last_seen_run = $run_id,
    a.advisory_id = $advisory_id,
    a.title = $title,
    a.source = $source,
    a.source_ref = $source_ref,
    a.cve_ids = $cve_ids,
    a.signature_valid = $signature_valid,
    a.hash_valid = $hash_valid
MERGE (v)-[r:HAS_ADVISORY]->(a)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""

SET_VENDOR_ADVISORY_STATUS: Final[LiteralString] = """
MATCH (a:VendorAdvisory {key: $key})
SET a.remediation_status = $status,
    a.last_seen_run = $run_id
"""

LINK_VENDOR_ADVISORY_TECH: Final[LiteralString] = """
MATCH (a:VendorAdvisory {key: $advisory_key})
MATCH (t:Technology {key: $tech_key})
MERGE (a)-[r:AFFECTS]->(t)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""

LINK_BUSINESS_UNIT_ASSET: Final[LiteralString] = """
MERGE (b:BusinessUnit {name: $business_unit})
ON CREATE SET b.first_seen_run = $run_id
MERGE (a:Asset {fqdn: $fqdn})
ON CREATE SET a.first_seen_run = $run_id
MERGE (b)-[r:OWNS]->(a)
ON CREATE SET r.first_seen_run = $run_id
SET r.last_seen_run = $run_id
"""


def technology_key(product: str, version: str | None) -> str:
    """Stable identity for a :Technology node (case-insensitive product + version)."""
    return f"{product.strip().lower()}@{(version or '*').strip().lower()}"


def api_key(fqdn: str, protocol: str, base_path: str, version: str | None) -> str:
    """Stable identity for an :API node."""
    path = "/" + base_path.strip().strip("/")
    return f"{fqdn.lower()}|{protocol}|{path}|{version or '*'}"


def _confidence(value: float) -> float:
    if not 0.0 <= value <= 1.0:
        raise ValueError(f"confidence must be within 0.00-1.00, got {value}")
    return round(value, 4)


def _evidence(evidence: Mapping[str, Any] | None) -> str:
    # Neo4j properties cannot hold nested maps; evidence is stored as canonical JSON.
    return json.dumps(dict(evidence or {}), sort_keys=True, separators=(",", ":"), default=str)


LINK_TRUST: Final[LiteralString] = """
MATCH (a:Asset {fqdn: $src}), (b:Asset {fqdn: $dst})
MERGE (a)-[r:TRUSTS {kind: $kind}]->(b)
SET r.confidence = $confidence, r.evidence = $evidence, r.last_seen_run = $run_id
"""

NODE_KEY: Final[Mapping[str, str]] = {
    "Asset": "fqdn",
    "API": "key",
    "Technology": "key",
    "CVE": "id",
    "ThirdParty": "name",
    "VendorAdvisory": "key",
    "IP": "address",
    "ASN": "number",
}
"""Identifying property per label; clients see ``Label:value`` names, never database ids."""

GRAPH_EDGE_TYPES: Final[tuple[str, ...]] = (
    "TRUSTS",
    "EXPOSES_API",
    "RUNS_TECH",
    "HAS_CVE",
    "DEPENDS_ON",
    "HOSTS_OR_PROVIDES",
    "HAS_ADVISORY",
    "AFFECTS",
)
"""Relationship types that make up attack paths. ``:Lead`` nodes are never traversed."""

READ_GRAPH: Final[LiteralString] = """
MATCH (s)-[r]->(d)
WHERE type(r) IN $types AND NOT 'Lead' IN labels(s) AND NOT 'Lead' IN labels(d)
RETURN labels(s)[0] AS source_label, properties(s) AS source,
       type(r) AS rel, properties(r) AS rel_props,
       labels(d)[0] AS target_label, properties(d) AS target
LIMIT $limit
"""

READ_ATTACK_PATH: Final[LiteralString] = """
MATCH (entry:Asset {internet_facing: true})
MATCH (target) WHERE $label IN labels(target) AND target[$key] = $value AND entry <> target
MATCH p = shortestPath(
  (entry)-[:TRUSTS|EXPOSES_API|RUNS_TECH|HAS_CVE|DEPENDS_ON|HOSTS_OR_PROVIDES|AFFECTS*..6]->(target)
)
WHERE NONE(n IN nodes(p) WHERE 'Lead' IN labels(n))
RETURN [n IN nodes(p) | {label: labels(n)[0], props: properties(n)}] AS nodes,
       [r IN relationships(p) | {type: type(r), props: properties(r)}] AS rels
ORDER BY length(p)
LIMIT 1
"""


class Neo4jRepository:
    """Async writer for the attack-surface graph."""

    def __init__(self, driver: AsyncDriver, *, database: str = "neo4j") -> None:
        self._driver = driver
        self._database = database

    async def ensure_schema(self) -> None:
        """Create uniqueness constraints and lookup indexes (idempotent)."""
        async with self._driver.session(database=self._database) as session:
            for statement in SCHEMA_STATEMENTS:
                result = await session.run(statement)
                await result.consume()

    async def _write(self, query: LiteralString, params: dict[str, Any]) -> None:
        async def work(tx: AsyncManagedTransaction) -> None:
            result = await tx.run(query, params)
            await result.consume()

        async with self._driver.session(database=self._database) as session:
            await session.execute_write(work)

    async def upsert_asset(
        self,
        *,
        run_id: str,
        fqdn: str,
        is_shadow: bool,
        internet_facing: bool,
        environment: str | None = None,
        env_confidence: float | None = None,
        attribution_source: str | None = None,
        attribution_confidence: float | None = None,
    ) -> None:
        await self._write(
            UPSERT_ASSET,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "environment": environment,
                "env_confidence": None if env_confidence is None else _confidence(env_confidence),
                "is_shadow": is_shadow,
                "attribution_source": attribution_source,
                "attribution_confidence": (
                    None if attribution_confidence is None else _confidence(attribution_confidence)
                ),
                "internet_facing": internet_facing,
            },
        )

    async def set_asset_edge(
        self,
        *,
        run_id: str,
        fqdn: str,
        cdn: str | None,
        waf: str | None,
        cloud_provider: str | None,
        dns_security: Mapping[str, Any] | None,
        tls_issuer: str | None,
        tls_not_after: str | None,
    ) -> None:
        """T1.2 edge properties of an asset (Phase 3)."""
        await self._write(
            SET_ASSET_EDGE,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "cdn": cdn,
                "waf": waf,
                "cloud_provider": cloud_provider,
                "dns_security": None if dns_security is None else _evidence(dns_security),
                "tls_issuer": tls_issuer,
                "tls_not_after": tls_not_after,
            },
        )

    async def link_asset_ip(
        self, *, run_id: str, fqdn: str, address: str, ip_version: int, record_type: str
    ) -> None:
        await self._write(
            LINK_ASSET_IP,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "address": address,
                "ip_version": ip_version,
                "record_type": record_type,
            },
        )

    async def link_ip_asn(
        self,
        *,
        run_id: str,
        address: str,
        asn: str,
        org: str | None = None,
        cloud_provider: str | None = None,
    ) -> None:
        await self._write(
            LINK_IP_ASN,
            {
                "run_id": run_id,
                "address": address,
                "asn": asn.upper() if asn.upper().startswith("AS") else f"AS{asn}",
                "org": org,
                "cloud_provider": cloud_provider,
            },
        )

    async def upsert_api(
        self,
        *,
        run_id: str,
        fqdn: str,
        name: str,
        protocol: str,
        base_path: str,
        version: str | None,
        auth_type: str | None,
        exposure: str | None,
        is_documented: bool,
        is_shadow: bool,
    ) -> str:
        if protocol not in {"REST", "SOAP", "GraphQL"}:
            raise ValueError(f"unsupported API protocol: {protocol}")
        key = api_key(fqdn, protocol, base_path, version)
        await self._write(
            UPSERT_API,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "key": key,
                "name": name,
                "protocol": protocol,
                "base_path": base_path,
                "version": version,
                "auth_type": auth_type,
                "exposure": exposure,
                "is_documented": is_documented,
                "is_shadow": is_shadow,
            },
        )
        return key

    async def link_asset_tech(
        self,
        *,
        run_id: str,
        fqdn: str,
        product: str,
        version: str | None,
        category: str,
        confidence: float,
        source_layer: str,
        evidence: Mapping[str, Any],
    ) -> str:
        key = technology_key(product, version)
        await self._write(
            LINK_ASSET_TECH,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "key": key,
                "product": product,
                "version": version,
                "category": category,
                "confidence": _confidence(confidence),
                "evidence": _evidence(evidence),
                "source_layer": source_layer,
            },
        )
        return key

    async def link_tech_cve(
        self,
        *,
        run_id: str,
        tech_key: str,
        cve_id: str,
        cvss: float | None,
        epss: float | None,
        in_kev: bool,
        applicable: bool | None,
        vex_status: str | None,
    ) -> None:
        await self._write(
            LINK_TECH_CVE,
            {
                "run_id": run_id,
                "tech_key": tech_key,
                "cve_id": cve_id.upper(),
                "cvss": cvss,
                "epss": epss,
                "in_kev": in_kev,
                "applicable": applicable,
                "vex_status": vex_status,
            },
        )

    async def link_asset_third_party(
        self,
        *,
        run_id: str,
        fqdn: str,
        name: str,
        category: str,
        confidence: float,
        evidence: Mapping[str, Any],
    ) -> None:
        await self._write(
            LINK_ASSET_THIRD_PARTY,
            {
                "run_id": run_id,
                "fqdn": fqdn.lower().rstrip("."),
                "name": name,
                "category": category,
                "confidence": _confidence(confidence),
                "evidence": _evidence(evidence),
            },
        )

    async def upsert_third_party_vendor(
        self, *, run_id: str, vendor: str, criticality: str
    ) -> None:
        await self._write(
            UPSERT_THIRD_PARTY_VENDOR,
            {"run_id": run_id, "vendor": vendor, "criticality": criticality},
        )

    async def link_third_party_tech(self, *, run_id: str, name: str, tech_key: str) -> None:
        await self._write(
            LINK_THIRD_PARTY_TECH, {"run_id": run_id, "name": name, "tech_key": tech_key}
        )

    async def upsert_vendor_advisory(
        self,
        *,
        run_id: str,
        vendor: str,
        criticality: str,
        key: str,
        advisory_id: str,
        title: str,
        source: str,
        source_ref: str,
        cve_ids: tuple[str, ...],
        signature_valid: bool,
        hash_valid: bool,
        status: str,
    ) -> None:
        await self._write(
            UPSERT_VENDOR_INTEL,
            {
                "run_id": run_id,
                "vendor": vendor,
                "criticality": criticality,
                "key": key,
                "advisory_id": advisory_id,
                "title": title,
                "source": source,
                "source_ref": source_ref,
                "cve_ids": list(cve_ids),
                "signature_valid": signature_valid,
                "hash_valid": hash_valid,
                "status": status,
            },
        )

    async def set_vendor_advisory_status(self, *, run_id: str, key: str, status: str) -> None:
        await self._write(
            SET_VENDOR_ADVISORY_STATUS,
            {"run_id": run_id, "key": key, "status": status},
        )

    async def link_vendor_advisory_tech(
        self, *, run_id: str, advisory_key: str, tech_key: str
    ) -> None:
        await self._write(
            LINK_VENDOR_ADVISORY_TECH,
            {"run_id": run_id, "advisory_key": advisory_key, "tech_key": tech_key},
        )

    async def link_business_unit_asset(self, *, run_id: str, business_unit: str, fqdn: str) -> None:
        await self._write(
            LINK_BUSINESS_UNIT_ASSET,
            {"run_id": run_id, "business_unit": business_unit, "fqdn": fqdn.lower().rstrip(".")},
        )

    async def link_trust(
        self,
        *,
        run_id: str,
        src: str,
        dst: str,
        kind: str,
        confidence: float,
        evidence: str,
    ) -> None:
        """Record a trust link between two known assets (Risk Scoring.md section 4)."""
        await self._write(
            LINK_TRUST,
            {
                "run_id": run_id,
                "src": src.lower().rstrip("."),
                "dst": dst.lower().rstrip("."),
                "kind": kind,
                "confidence": _confidence(confidence),
                "evidence": evidence,
            },
        )

    async def _read(self, query: LiteralString, params: dict[str, Any]) -> list[dict[str, Any]]:
        async def work(tx: AsyncManagedTransaction) -> list[dict[str, Any]]:
            result = await tx.run(query, params)
            return [dict(record) async for record in result]

        async with self._driver.session(database=self._database) as session:
            return await session.execute_read(work)

    async def read_graph(self, *, limit: int = 5000) -> list[dict[str, Any]]:
        """Edges (with both end nodes) for the Sigma.js graph; leads are excluded."""
        return await self._read(
            READ_GRAPH, {"types": list(GRAPH_EDGE_TYPES), "limit": max(1, min(limit, 20000))}
        )

    async def attack_path(self, label: str, value: str) -> dict[str, Any] | None:
        """Shortest path from an internet-facing asset to ``label``/``value`` (<= 6 hops)."""
        key = NODE_KEY.get(label)
        if key is None:
            raise ValueError(f"unknown node label {label!r}")
        rows = await self._read(READ_ATTACK_PATH, {"label": label, "key": key, "value": value})
        return rows[0] if rows else None
