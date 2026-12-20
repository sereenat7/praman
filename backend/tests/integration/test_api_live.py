"""Live API: real tokens from the mock OIDC server, real PostgreSQL and Neo4j.

Needs a finished ``make discover-lab`` so there is a completed run to read. Mutations are
limited to harmless append-only events (a VEX ``under_investigation`` and a status note).
"""

from __future__ import annotations

import os
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import quote

import httpx
import pytest

from app.main import create_app

pytestmark = pytest.mark.integration
OIDC = os.environ.get("PRAMAN_IT_OIDC", "http://127.0.0.1:8090/labbank")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
ELEMENT_ID = re.compile(r"\d+:[0-9a-f-]{36}:\d+")


async def _token(role: str) -> str:
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as client:
        try:
            response = await client.post(
                f"{OIDC}/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": "it",
                    "client_secret": "it",
                    "scope": f"praman:{role}",
                },
            )
        except httpx.ConnectError:
            pytest.skip("the mock OIDC server is not reachable")
    response.raise_for_status()
    return str(response.json()["access_token"])


@asynccontextmanager
async def _client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app()
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
            yield client


async def _auth(role: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {await _token(role)}"}


async def _first_finding(client: httpx.AsyncClient, headers: dict[str, str]) -> str:
    page = await client.get("/api/v1/inventories/vulns?limit=5", headers=headers)
    assert page.status_code == 200, page.text
    rows = page.json()["rows"]
    if not rows:
        pytest.skip("no findings yet: run `make discover-lab` first")
    return str(rows[0]["finding_ref"])


async def test_unauthenticated_is_401_and_auditor_cannot_write() -> None:
    async with _client() as client:
        assert (await client.get("/api/v1/leads")).status_code == 401
        auditor = await _auth("auditor")
        ref = await _first_finding(client, auditor)
        response = await client.post(
            f"/api/v1/findings/{quote(ref, safe='')}/vex",
            json={"state": "under_investigation", "justification": "auditor attempt"},
            headers=auditor,
        )
        assert response.status_code == 403
        assert (
            await client.post(
                "/api/v1/scans/trigger", json={"domains": ["labbank.local"]}, headers=auditor
            )
        ).status_code == 403


async def test_no_response_contains_a_database_or_graph_id() -> None:
    async with _client() as client:
        headers = await _auth("admin")
        ref = await _first_finding(client, headers)
        paths = [
            "/api/v1/dashboard/executive",
            "/api/v1/leads",
            "/api/v1/vendors/advisories",
            "/api/v1/graph/attack-paths",
            "/api/v1/diffs/latest",
            "/api/v1/audit/logs?limit=50",
            f"/api/v1/findings/{quote(ref, safe='')}",
            *[
                f"/api/v1/inventories/{t}?limit=100"
                for t in ("assets", "apis", "infra", "vulns", "third_parties", "shadow")
            ],
        ]
        for path in paths:
            response = await client.get(path, headers=headers)
            assert response.status_code == 200, (path, response.text[:200])
            assert not UUID.search(response.text), f"{path} exposes a UUID"
            assert not ELEMENT_ID.search(response.text), f"{path} exposes a graph element id"


async def test_inventories_carry_evidence_and_confidence() -> None:
    async with _client() as client:
        headers = await _auth("analyst")
        for kind in ("assets", "apis", "vulns"):
            page = (
                await client.get(f"/api/v1/inventories/{kind}?limit=50", headers=headers)
            ).json()
            assert page["total"] >= 1, kind
            for row in page["rows"]:
                assert row["confidence"] is None or re.fullmatch(r"[01]\.\d\d", row["confidence"])
                assert row["evidence"], f"{kind} row without evidence"


async def test_finding_detail_shows_every_scoring_factor_and_ordering_is_by_tier() -> None:
    async with _client() as client:
        headers = await _auth("analyst")
        rows = (await client.get("/api/v1/inventories/vulns?limit=200", headers=headers)).json()[
            "rows"
        ]
        order = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
        tiers = [order[r["tier"]] for r in rows if r["tier"]]
        assert tiers == sorted(tiers)
        detail = (
            await client.get(
                f"/api/v1/findings/{quote(rows[0]['finding_ref'], safe='')}", headers=headers
            )
        ).json()
        score = detail["score"]
        assert set(score["factors"]) == {
            "p_threat", "exposure", "ai_applicability", "p_reach", "cvss_be", "b_blast",
        }  # fmt: skip
        assert re.fullmatch(r"\d+\.\d{6}", score["raw_risk"])
        assert len(score["rules_sha256"]) == 64
        assert detail["primary_evidence"]
        assert detail["remediation"] is not None


async def test_analyst_vex_event_is_audited_and_visible_in_history() -> None:
    async with _client() as client:
        analyst = await _auth("analyst")
        ref = await _first_finding(client, analyst)
        encoded = quote(ref, safe="")
        response = await client.post(
            f"/api/v1/findings/{encoded}/vex",
            json={"state": "under_investigation", "justification": "integration test note"},
            headers=analyst,
        )
        assert response.status_code == 200, response.text
        detail = (await client.get(f"/api/v1/findings/{encoded}", headers=analyst)).json()
        assert detail["vex_history"][0]["state"] == "under_investigation"
        assert detail["score"]["status"] == "Open"  # only not_affected / fixed close a finding
        status = await client.post(
            f"/api/v1/findings/{encoded}/status",
            json={"status": "IN_PROGRESS", "note": "integration test"},
            headers=analyst,
        )
        assert status.status_code == 200
        logs = (
            await client.get("/api/v1/audit/logs?limit=20", headers=await _auth("auditor"))
        ).json()
        actions = {row["action"] for row in logs["logs"]}
        assert {"api.vex.accept", "api.finding.status"} <= actions


async def test_csv_export_and_the_audit_role_split() -> None:
    async with _client() as client:
        analyst = await _auth("analyst")
        csv_response = await client.get("/api/v1/inventories/assets?format=csv", headers=analyst)
        assert csv_response.headers["content-type"].startswith("text/csv")
        assert csv_response.text.splitlines()[0].startswith("name,")
        assert (await client.get("/api/v1/audit/logs", headers=analyst)).status_code == 403
        auditor = await _auth("auditor")
        assert (await client.get("/api/v1/audit/logs", headers=auditor)).status_code == 200
        assert (
            await client.get("/api/v1/audit/logs?format=csv", headers=auditor)
        ).status_code == 200


async def test_graph_returns_nodes_edges_and_an_attack_path_with_a_narrative() -> None:
    async with _client() as client:
        headers = await _auth("analyst")
        graph = (await client.get("/api/v1/graph/attack-paths", headers=headers)).json()
        assert graph["nodes"]
        assert graph["edges"]
        assert all(":" in n["id"] for n in graph["nodes"])
        assert not any(n["type"] == "lead" for n in graph["nodes"])
        targets = [n["id"] for n in graph["nodes"] if n["type"] in {"cve", "asset"}]
        found = None
        for target in targets:
            result = (
                await client.get(
                    f"/api/v1/graph/attack-paths?target={quote(target, safe='')}", headers=headers
                )
            ).json()
            if result["path"]:
                found = result["path"]
                break
        assert found is not None, "no node is reachable from an internet-facing asset"
        assert found["narrative"]["generated_by"] in {"llm", "rule"}
        assert len(found["narrative"]["steps"]) == len(found["steps"])


async def test_unknown_inventory_and_missing_finding_are_404() -> None:
    async with _client() as client:
        headers = await _auth("analyst")
        assert (await client.get("/api/v1/inventories/nope", headers=headers)).status_code == 404
        assert (
            await client.get("/api/v1/findings/not|a|finding", headers=headers)
        ).status_code == 404
