"""Invariants of the Mode A dataset that later phases rely on (AC-3 among them)."""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import re
from collections import defaultdict
from types import ModuleType
from typing import Any

import pytest
import yaml

from adapters.base import ApiProtocol, SpecFormat
from adapters.normalize import derive_spec_metadata, load_specs_index
from app.config import REPO_ROOT
from tests.unit.adapter_fixtures import SIM, cmdb_rows, waf_rows
from workers.policy_gate import PolicyGate, Tool

SHADOW_EXPECTED = {
    ("payments.labbank.local", "POST", "/payments/v2/internal/refund-override"),
    ("payments.labbank.local", "GET", "/payments/v2/debug/ledger/{id}"),
}
_ID_SEGMENT = re.compile(r"^(?:[A-Z]{3}\d+|\d+|[0-9a-f-]{36})$")
INDEX = load_specs_index((SIM / "specs" / "specs_index.yaml").read_bytes())


def _documented_operations() -> dict[str, list[tuple[str, re.Pattern[str]]]]:
    """host -> [(method, path regex)] from the documented specs."""
    ops: dict[str, list[tuple[str, re.Pattern[str]]]] = defaultdict(list)
    for entry in INDEX:
        host, base = entry["asset_fqdn"], entry["base_path"].rstrip("/")
        path = SIM / "specs" / entry["file"]
        protocol = ApiProtocol(entry["protocol"])
        if protocol is ApiProtocol.REST:
            text = path.read_bytes()
            doc = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
            for template, methods in doc["paths"].items():
                pattern = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template))
                regex = re.compile("^" + re.escape(base) + pattern + "$")
                for method in methods:
                    ops[host].append((method.upper(), regex))
        else:  # SOAP endpoint (POST calls, GET ?wsdl) and GraphQL endpoint (POST)
            regex = re.compile("^" + re.escape(base) + "$")
            ops[host].append(("POST", regex))
            if protocol is ApiProtocol.SOAP:
                ops[host].append(("GET", regex))
    return ops


def _template(path: str) -> str:
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in path.split("/"))


def test_waf_log_contains_exactly_two_shadow_apis() -> None:
    """Reference implementation of the Phase 3 shadow-API rule (PRD AC-3)."""
    ops = _documented_operations()
    shadow: set[tuple[str, str, str]] = set()
    for row in waf_rows():
        if not 200 <= row["status"] < 300:
            continue
        path = row["uri"].split("?", 1)[0]
        documented = any(
            method == row["method"] and regex.match(path) for method, regex in ops[row["host"]]
        )
        if not documented:
            shadow.add((row["host"], row["method"], _template(path)))
    assert shadow == SHADOW_EXPECTED


def test_every_documented_operation_has_traffic() -> None:
    ops = _documented_operations()
    hit: set[tuple[str, str, str]] = set()
    for row in waf_rows():
        path = row["uri"].split("?", 1)[0]
        for method, regex in ops[row["host"]]:
            if method == row["method"] and regex.match(path):
                hit.add((row["host"], method, regex.pattern))
    expected = {(h, m, r.pattern) for h, entries in ops.items() for m, r in entries}
    assert hit == expected


def test_noise_never_returns_success() -> None:
    for row in waf_rows():
        if row["ua"].startswith(("Mozilla/5.0 zgrab", "python-requests", "Nuclei")):
            assert row["status"] in {403, 404}


def test_waf_log_uses_documentation_ip_ranges_only() -> None:
    allowed = [
        ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ]
    for row in waf_rows():
        ip = ipaddress.ip_address(row["client_ip"])
        assert any(ip in net for net in allowed), row["client_ip"]


def _load_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "generate_waf_logs", SIM / "scripts" / "generate_waf_logs.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_waf_log_matches_seeded_generator() -> None:
    assert _load_generator().main(["--check"]) == 0


# GraphQL SDL carries no endpoint metadata, so the index is authoritative for it.
DERIVABLE = [e for e in INDEX if not str(e["file"]).endswith(".graphql")]


@pytest.mark.parametrize("entry", DERIVABLE, ids=[e["file"] for e in DERIVABLE])
def test_index_agrees_with_spec_documents(entry: dict[str, Any]) -> None:
    path = SIM / "specs" / entry["file"]
    derived = derive_spec_metadata(path.name, path.read_bytes())
    assert derived["name"] == entry["name"]
    assert derived["asset_fqdn"] == entry["asset_fqdn"]
    assert derived["base_path"] == entry["base_path"]
    assert derived["version"] == str(entry["version"])
    assert derived["auth_type"] == entry["auth_type"]
    assert derived["spec_format"] in {
        SpecFormat.OPENAPI_JSON,
        SpecFormat.OPENAPI_YAML,
        SpecFormat.WSDL,
    }


def test_cmdb_hosts_resolve_to_policy_scopes() -> None:
    gate = PolicyGate.from_path(
        REPO_ROOT / "infra" / "target_policy.yml", global_passive_only=False
    )
    for row in cmdb_rows():
        scope = gate.resolve_scope(row["fqdn"], tool=Tool.BBOT)
        if row["fqdn"].endswith("au.bank.in"):
            assert scope.passive_only
        else:
            assert scope.name == "labbank-simulation"
            assert gate.resolve_scope(row["ip_address"], tool=Tool.NUCLEI).name == scope.name


def test_compose_static_ips_match_cmdb() -> None:
    compose = yaml.safe_load((SIM / "docker-compose.sim.yml").read_text(encoding="utf-8"))
    assigned: dict[str, str] = {}
    for service in compose["services"].values():
        network = (service.get("networks") or {}).get("labbank-sim") or {}
        for alias in network.get("aliases", []):
            assigned[alias] = network["ipv4_address"]
    for row in cmdb_rows():
        if row["ip_address"]:
            assert assigned[row["fqdn"]] == row["ip_address"], row["fqdn"]
    subnet = compose["networks"]["labbank-sim"]["ipam"]["config"][0]["subnet"]
    assert subnet == "172.29.0.0/16"


def test_every_sbom_maps_to_a_cmdb_application() -> None:
    applications = {row["application"] for row in cmdb_rows()}
    for path in (SIM / "sboms").glob("*.cdx.json"):
        bom = json.loads(path.read_bytes())
        assert bom["metadata"]["component"]["name"] in applications
        for component in bom["components"]:
            assert component["purl"].startswith("pkg:")


def test_seeded_sboms_include_known_exploited_components() -> None:
    purls = {
        c["purl"]
        for path in (SIM / "sboms").glob("*.cdx.json")
        for c in json.loads(path.read_bytes())["components"]
    }
    # CVE-2021-44228 (Log4Shell) and CVE-2022-22965 (Spring4Shell) are CISA KEV entries.
    assert "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" in purls
    assert "pkg:maven/org.springframework/spring-beans@5.3.17" in purls
