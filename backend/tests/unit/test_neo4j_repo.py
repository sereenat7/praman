"""Neo4j repository: schema statements and parameterized writes, against a recording driver."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from types import TracebackType
from typing import Any, cast

import pytest
from neo4j import AsyncDriver

from db import neo4j_repo
from db.neo4j_repo import (
    SCHEMA_STATEMENTS,
    Neo4jRepository,
    api_key,
    technology_key,
)


class _Result:
    async def consume(self) -> None:
        return None


class _Tx:
    def __init__(self, log: list[tuple[str, dict[str, Any]]]) -> None:
        self._log = log

    async def run(self, query: str, params: dict[str, Any] | None = None) -> _Result:
        self._log.append((query, dict(params or {})))
        return _Result()


class _Session:
    def __init__(self, log: list[tuple[str, dict[str, Any]]], writes: list[int]) -> None:
        self._log = log
        self._writes = writes

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    async def run(self, query: str, params: dict[str, Any] | None = None) -> _Result:
        self._log.append((query, dict(params or {})))
        return _Result()

    async def execute_write(self, work: Callable[[_Tx], Awaitable[None]]) -> None:
        self._writes.append(1)
        await work(_Tx(self._log))


class RecordingDriver:
    def __init__(self) -> None:
        self.log: list[tuple[str, dict[str, Any]]] = []
        self.writes: list[int] = []
        self.databases: list[str] = []

    def session(self, *, database: str) -> _Session:
        self.databases.append(database)
        return _Session(self.log, self.writes)


@pytest.fixture
def driver() -> RecordingDriver:
    return RecordingDriver()


@pytest.fixture
def repo(driver: RecordingDriver) -> Neo4jRepository:
    return Neo4jRepository(cast(AsyncDriver, driver), database="praman")


def _all_queries() -> list[str]:
    return [
        value
        for name, value in vars(neo4j_repo).items()
        if name.isupper() and isinstance(value, str) and "MERGE" in value
    ]


def test_schema_covers_every_node_label() -> None:
    joined = "\n".join(SCHEMA_STATEMENTS)
    for label in ("Asset", "IP", "ASN", "API", "Technology", "CVE", "ThirdParty", "BusinessUnit"):
        assert re.search(rf"FOR \(n:{label}\) REQUIRE n\.\w+ IS UNIQUE", joined), label
    assert all("IF NOT EXISTS" in s for s in SCHEMA_STATEMENTS)


def test_queries_cover_every_relationship_type() -> None:
    joined = "\n".join(_all_queries())
    for rel in (
        "RESOLVES_TO",
        "BELONGS_TO",
        "EXPOSES_API",
        "RUNS_TECH",
        "HAS_CVE",
        "AFFECTS",
        "DEPENDS_ON",
        "HOSTS_OR_PROVIDES",
        "OWNS",
    ):
        assert f":{rel}" in joined, rel


@pytest.mark.parametrize("query", _all_queries())
def test_queries_are_parameterized_and_balanced(query: str) -> None:
    assert query.count("(") == query.count(")")
    assert query.count("[") == query.count("]")
    assert query.count("{") == query.count("}")
    # No string interpolation markers and every property map binds a parameter.
    assert "%s" not in query
    assert "{}" not in query
    for prop_map in re.findall(r"\{([^}]*)\}", query):
        assert "$" in prop_map
    assert "$run_id" in query


async def test_ensure_schema_runs_all_statements(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    await repo.ensure_schema()
    assert [q for q, _ in driver.log] == list(SCHEMA_STATEMENTS)
    assert set(driver.databases) == {"praman"}


async def test_upsert_asset_normalises_and_bounds(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    await repo.upsert_asset(
        run_id="run-1",
        fqdn="NetBanking.AU.bank.in.",
        is_shadow=True,
        internet_facing=True,
        environment="Prod",
        env_confidence=0.91234,
    )
    query, params = driver.log[-1]
    assert query == neo4j_repo.UPSERT_ASSET
    assert params["fqdn"] == "netbanking.au.bank.in"
    assert params["env_confidence"] == 0.9123
    assert driver.writes == [1]


async def test_confidence_out_of_range_rejected(repo: Neo4jRepository) -> None:
    with pytest.raises(ValueError, match=r"0\.00-1\.00"):
        await repo.upsert_asset(
            run_id="r",
            fqdn="a.au.bank.in",
            is_shadow=False,
            internet_facing=True,
            env_confidence=1.2,
        )


async def test_link_asset_tech_serialises_evidence(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    key = await repo.link_asset_tech(
        run_id="run-1",
        fqdn="www.au.bank.in",
        product="nginx",
        version="1.24.0",
        category="web-server",
        confidence=0.85,
        source_layer="BBOT Passive",
        evidence={"header": "Server: nginx/1.24.0", "nested": {"a": 1}},
    )
    assert key == technology_key("NGINX", "1.24.0") == "nginx@1.24.0"
    _, params = driver.log[-1]
    assert json.loads(params["evidence"]) == {"header": "Server: nginx/1.24.0", "nested": {"a": 1}}


async def test_upsert_api_rejects_unknown_protocol(repo: Neo4jRepository) -> None:
    with pytest.raises(ValueError, match="protocol"):
        await repo.upsert_api(
            run_id="r",
            fqdn="api.labbank.local",
            name="x",
            protocol="gRPC",
            base_path="/",
            version=None,
            auth_type=None,
            exposure=None,
            is_documented=False,
            is_shadow=False,
        )


async def test_upsert_api_returns_stable_key(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    key = await repo.upsert_api(
        run_id="r",
        fqdn="API.labbank.local",
        name="Payments API",
        protocol="REST",
        base_path="/payments/",
        version="v2",
        auth_type="OAuth2",
        exposure="Internet",
        is_documented=True,
        is_shadow=False,
    )
    assert key == api_key("api.labbank.local", "REST", "payments", "v2")
    assert key == "api.labbank.local|REST|/payments|v2"
    assert driver.log[-1][1]["key"] == key


async def test_asn_is_normalised(repo: Neo4jRepository, driver: RecordingDriver) -> None:
    await repo.link_ip_asn(run_id="r", address="203.0.113.7", asn="13335", org="Cloudflare")
    assert driver.log[-1][1]["asn"] == "AS13335"
    await repo.link_ip_asn(run_id="r", address="203.0.113.7", asn="as13335")
    assert driver.log[-1][1]["asn"] == "AS13335"


async def test_remaining_writers_issue_one_transaction_each(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    await repo.link_asset_ip(
        run_id="r", fqdn="a.au.bank.in", address="203.0.113.7", ip_version=4, record_type="A"
    )
    await repo.link_tech_cve(
        run_id="r",
        tech_key="nginx@1.24.0",
        cve_id="cve-2024-7347",
        cvss=4.7,
        epss=0.0012,
        in_kev=False,
        applicable=None,
        vex_status="in_triage",
    )
    await repo.link_asset_third_party(
        run_id="r",
        fqdn="a.au.bank.in",
        name="Razorpay",
        category="payment",
        confidence=0.9,
        evidence={"csp": "script-src checkout.razorpay.com"},
    )
    await repo.link_third_party_tech(run_id="r", name="Razorpay", tech_key="nginx@1.24.0")
    await repo.link_business_unit_asset(run_id="r", business_unit="Retail", fqdn="A.au.bank.in")
    assert len(driver.writes) == 5
    assert driver.log[1][1]["cve_id"] == "CVE-2024-7347"
    assert driver.log[-1][1]["fqdn"] == "a.au.bank.in"


async def test_vendor_advisory_graph_tracks_criticality_and_status(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    await repo.upsert_third_party_vendor(
        run_id="run",
        vendor="Example Banking Platform",
        criticality="critical",
    )
    await repo.upsert_vendor_advisory(
        run_id="run",
        vendor="Example Banking Platform",
        criticality="critical",
        key="Example Banking Platform:ADV-1:abc",
        advisory_id="ADV-1",
        title="Synthetic advisory",
        source="csaf",
        source_ref="https://vendor.example.test/advisory.json",
        cve_ids=("CVE-2099-0001",),
        signature_valid=True,
        hash_valid=True,
        status="OPEN",
    )
    await repo.set_vendor_advisory_status(
        run_id="run",
        key="Example Banking Platform:ADV-1:abc",
        status="RESOLVED",
    )

    assert "business_criticality" in driver.log[0][0]
    assert "HAS_ADVISORY" in driver.log[1][0]
    assert driver.log[1][1]["cve_ids"] == ["CVE-2099-0001"]
    assert driver.log[2][1]["status"] == "RESOLVED"


async def test_vendor_advisory_links_only_existing_technology(
    repo: Neo4jRepository, driver: RecordingDriver
) -> None:
    await repo.link_vendor_advisory_tech(
        run_id="run",
        advisory_key="Example Vendor:ADV-1:fingerprint",
        tech_key=technology_key("Example Gateway", "2.4"),
    )

    query, params = driver.log[-1]
    assert "MATCH (t:Technology {key: $tech_key})" in query
    assert "MERGE (a)-[r:AFFECTS]->(t)" in query
    assert params == {
        "run_id": "run",
        "advisory_key": "Example Vendor:ADV-1:fingerprint",
        "tech_key": "example gateway@2.4",
    }
