"""BIA loading (both modes), the attack-path narrator, graph Cypher and repository mapping."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.config import REPO_ROOT
from db import neo4j_repo
from db.neo4j_repo import GRAPH_EDGE_TYPES, NODE_KEY, Neo4jRepository
from db.risk_repo import RiskRepository, ScoringData, prod_assets
from ml import path_narrator
from ml.llm_client import PrivateLlmClient
from risk.bia import Bia
from risk.bia_source import BiaSourceError, load_bia
from risk.scoring import PathStep
from workers.policy_gate import PolicyAuditEvent, PolicyGate, PolicyViolationError

D = Decimal
GATE = PolicyGate.from_path(REPO_ROOT / "infra" / "target_policy.yml", global_passive_only=True)


class Sink:
    async def record(self, event: PolicyAuditEvent) -> None:
        return None


def _http(handler: Any = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.MockTransport(handler or (lambda r: httpx.Response(404)))
    )


async def _load(source: str, http: httpx.AsyncClient, allowed: list[str] | None = None) -> Bia:
    return await load_bia(
        source,
        sim_root=REPO_ROOT,
        http=http,
        gate=GATE,
        audit=Sink(),
        allowed_hosts=allowed or [],
        actor="t",
        role="system",
    )


async def test_mode_a_fixture_loads_and_covers_the_lab() -> None:
    bia = await _load("sim_bia://sim/bia/bia.json", _http())
    assert bia.version == "sim-bia-2026.1"
    assert bia.asset("netbanking.labbank.local") is not None
    assert any(link.kind == "shared-credentials" for link in bia.trust_links)
    cmdb = (REPO_ROOT / "sim" / "data" / "cmdb_assets.csv").read_text().splitlines()[1:]
    for row in cmdb:
        assert bia.asset(row.split(",")[1]) is not None, row


async def test_mode_b_returns_the_same_dto_over_gated_https() -> None:
    document = (REPO_ROOT / "sim" / "bia" / "bia.json").read_text()
    http = _http(lambda r: httpx.Response(200, text=document))
    live = await _load("https://bia.bank.example/export.json", http, ["bia.bank.example"])
    assert live == await _load("sim_bia://sim/bia/bia.json", _http())


async def test_bia_source_refuses_escapes_unlisted_hosts_and_bad_schemes() -> None:
    with pytest.raises(BiaSourceError, match="escapes"):
        await _load("sim_bia://../../etc/passwd", _http())
    with pytest.raises(PolicyViolationError, match="not allow-listed"):
        await _load("https://unlisted.example/x.json", _http(), ["bia.bank.example"])
    with pytest.raises(BiaSourceError, match="must be"):
        await _load("ftp://x/y", _http())
    with pytest.raises(BiaSourceError):
        await _load("sim_bia://sim/bia/missing.json", _http())
    bad = _http(lambda r: httpx.Response(200, text="{not json"))
    with pytest.raises(BiaSourceError):
        await _load("https://bia.bank.example/x", bad, ["bia.bank.example"])


PATH = (
    PathStep(
        src="dev-payments.labbank.local",
        dst="payments.labbank.local",
        kind="shared-credentials",
        confidence=D("0.6"),
        evidence="dev uses prod database credentials",
    ),
)


def _llm(reply: dict[str, Any] | None, status: int = 200) -> PrivateLlmClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if reply is None:
            raise httpx.ConnectError("down")
        body = {"model": "praman-judge", "choices": [{"message": {"content": json.dumps(reply)}}]}
        return httpx.Response(status, json=body)

    return PrivateLlmClient(
        base_url="http://ollama:11434/v1", model="praman-judge", http=_http(handler)
    )


async def test_narrator_uses_the_llm_when_it_covers_every_hop() -> None:
    reply = {
        "summary": "An attacker on the dev host can reach production payments.",
        "steps": ["dev-payments reaches payments via shared credentials."],
    }
    result = await path_narrator.narrate(_llm(reply), "dev-payments.labbank.local", PATH)
    assert (result.generated_by, result.model) == ("llm", "praman-judge")


async def test_narrator_falls_back_deterministically() -> None:
    wrong_steps = {"summary": "A summary that is long enough.", "steps": ["a", "b"]}
    for client in (None, _llm(None), _llm(wrong_steps), _llm({"bad": "shape"})):
        result = await path_narrator.narrate(client, "dev-payments.labbank.local", PATH)
        assert result.generated_by == "rule"
        assert "payments.labbank.local" in result.summary
        assert "shared-credentials" in result.steps[0]
    empty = await path_narrator.narrate(None, "x.labbank.local", ())
    assert empty.steps == ()


def test_graph_cypher_is_parameterised_and_never_touches_leads() -> None:
    for query in (neo4j_repo.READ_GRAPH, neo4j_repo.READ_ATTACK_PATH, neo4j_repo.LINK_TRUST):
        assert ";" not in query
    for query in (neo4j_repo.READ_GRAPH, neo4j_repo.READ_ATTACK_PATH):
        assert "'Lead' IN labels" in query  # leads are excluded from every graph read
    assert ":Lead" not in neo4j_repo.LINK_TRUST
    assert "$types" in neo4j_repo.READ_GRAPH
    assert "$limit" in neo4j_repo.READ_GRAPH
    assert "*..6" in neo4j_repo.READ_ATTACK_PATH  # the hop limit
    assert "TRUSTS" in GRAPH_EDGE_TYPES
    for label in ("Asset", "API", "Technology", "CVE", "ThirdParty", "VendorAdvisory"):
        assert label in NODE_KEY


async def test_attack_path_rejects_unknown_labels_before_touching_the_database() -> None:
    repo = Neo4jRepository(driver=None, database="neo4j")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown node label"):
        await repo.attack_path("Asset) DETACH DELETE (n", "x")


def test_repository_maps_a_findings_row_without_exposing_ids() -> None:
    row = SimpleNamespace(
        dedup_key="payments.labbank.local|pkg:maven/log4j@2.14.1|CVE-2021-44228",
        kind="CVE",
        identifier="CVE-2021-44228",
        asset_name="payments.labbank.local",
        in_kev=True,
        epss=0.97,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        cvss_base=D("10.0"),
        ai_applicability_probability=D("0.5"),
        primary_confidence=0.9,
        evidence={"flags": ["backport_suspected"], "severity": "critical", "details": {}},
    )
    vex = {row.dedup_key: SimpleNamespace(state="not_affected")}
    item = RiskRepository._to_input(row, {"payments.labbank.local"}, vex)  # type: ignore[arg-type]
    assert item.vex_accepted
    assert item.vex_state == "not_affected"
    assert item.epss == D("0.97")
    assert item.in_kev
    assert item.flags == ("backport_suspected",)
    unmapped = RiskRepository._to_input(
        SimpleNamespace(**{**row.__dict__, "asset_name": "infra/main.tf"}),  # type: ignore[arg-type]
        {"payments.labbank.local"},
        {},
    )
    assert unmapped.asset is None
    assert not unmapped.vex_accepted


def test_prod_assets_applies_the_low_confidence_worst_case_rule() -> None:
    data = ScoringData(
        findings=[],
        assets=[],
        internet_facing={},
        environments={
            "a": ("Prod", D("0.9"), ["Prod"]),
            "b": ("UAT", D("0.5"), ["UAT", "Prod"]),
            "c": ("UAT", D("0.9"), ["UAT", "Prod"]),
            "d": ("Dev", D("0.4"), ["Dev", "UAT"]),
        },
        started_at=None,  # type: ignore[arg-type]
    )
    assert prod_assets(data, D("0.60")) == {"a", "b"}


def test_the_documented_rules_file_is_where_the_settings_point() -> None:
    assert Path(REPO_ROOT / "infra" / "risk_rules.yml").exists()


def test_inventory_environment_outranks_the_classifier() -> None:
    from db.risk_repo import INVENTORY_CONFIDENCE

    assert INVENTORY_CONFIDENCE == 0.95


def test_evidence_never_carries_a_full_uuid() -> None:
    from app.queries import evidence_items, shorten_ids

    full = "0b96ce7f-4847-4f86-8962-7f6417c9d750"
    assert shorten_ids(f"{full}, 311c554b-92ef-426a-b8bc-7a40b2312430") == "0b96ce7f…, 311c554b…"
    assert shorten_ids("openapi-diff run b08e8fa0") == "openapi-diff run b08e8fa0"
    assert shorten_ids(None) is None
    items = evidence_items(
        {"items": [{"source": "traffic", "kind": "k", "value": f"id {full}", "reference": full}]}
    )
    assert full not in str(items)
    assert items[0]["reference"] == "0b96ce7f…"
