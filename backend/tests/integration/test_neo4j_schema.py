"""Live Neo4j: schema bootstrap is idempotent and writes are readable."""

from __future__ import annotations

import uuid

import pytest
from neo4j import AsyncGraphDatabase

from db.neo4j_repo import SCHEMA_STATEMENTS, Neo4jRepository

pytestmark = pytest.mark.integration


async def test_schema_bootstrap_and_upsert(neo4j_uri: str, neo4j_auth: tuple[str, str]) -> None:
    driver = AsyncGraphDatabase.driver(neo4j_uri, auth=neo4j_auth)
    try:
        await driver.verify_connectivity()
        repo = Neo4jRepository(driver)
        await repo.ensure_schema()
        await repo.ensure_schema()

        records, _, _ = await driver.execute_query("SHOW CONSTRAINTS YIELD name RETURN name")
        names = {r["name"] for r in records}
        expected = {s.split()[2] for s in SCHEMA_STATEMENTS if s.startswith("CREATE CONSTRAINT")}
        assert expected <= names

        fqdn = f"it-{uuid.uuid4().hex[:8]}.labbank.local"
        await repo.upsert_asset(run_id="it", fqdn=fqdn, is_shadow=False, internet_facing=False)
        await repo.upsert_asset(run_id="it2", fqdn=fqdn, is_shadow=True, internet_facing=False)
        records, _, _ = await driver.execute_query(
            "MATCH (a:Asset {fqdn: $fqdn}) RETURN count(a) AS n, "
            "a.first_seen_run AS first, a.last_seen_run AS last",
            fqdn=fqdn,
        )
        assert records[0]["n"] == 1
        assert records[0]["first"] == "it"
        assert records[0]["last"] == "it2"
        await driver.execute_query("MATCH (a:Asset {fqdn: $fqdn}) DETACH DELETE a", fqdn=fqdn)
    finally:
        await driver.close()
