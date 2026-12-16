"""T1.1 BBOT invocation (gated) and event parsing.

The event stream below is SYNTHETIC: hostnames are invented, IPs come from the
RFC 5737 documentation ranges and ASNs from the RFC 5398 documentation range.
It mirrors the BBOT 2.x ``-om json`` line format.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.config import REPO_ROOT
from intel.bbot import (
    EXTRA_PASSIVE_MODULES,
    BbotParseResult,
    build_invocation,
    load_bbot_secrets,
    output_file,
    parse_events,
    redacted_argv,
)
from workers.policy_gate import PolicyGate, parse_bbot_argv

POLICY = REPO_ROOT / "infra" / "target_policy.yml"

EVENTS: list[dict[str, Any]] = [
    {"type": "SCAN", "data": {"name": "run"}, "module": "TARGET"},
    {
        "type": "DNS_NAME",
        "data": "www.au.bank.in",
        "module": "crt",
        "tags": ["in-scope", "a-record", "cdn-cloudflare"],
        "timestamp": 1765900000.0,
        "dns_children": {"A": ["203.0.113.10"], "CNAME": ["www.au.bank.in.cdn.example.net."]},
    },
    {
        "type": "DNS_NAME",
        "data": "portal.au.bank.in",
        "module": "certspotter",
        "tags": ["a-record"],
        "timestamp": "2026-12-15T10:00:00+00:00",
        "dns_children": {"A": ["198.51.100.20"]},
    },
    {
        "type": "DNS_NAME",
        "data": "au.bank.in",
        "module": "TARGET",
        "tags": ["in-scope"],
        "dns_children": {
            "TXT": ["v=spf1 include:_spf.example.net -all"],
            "MX": ["mx1.example.net."],
        },
    },
    {
        "type": "RAW_DNS_RECORD",
        "module": "dnsbimi",
        "data": {
            "host": "default._bimi.au.bank.in",
            "type": "TXT",
            "answer": '"v=BIMI1; l=https://x"',
        },
    },
    {
        "type": "DNS_NAME",
        "data": "bank-affiliate.example",
        "module": "affiliates",
        "tags": ["affiliate"],
        "dns_children": {"A": ["192.0.2.50"]},
    },
    {
        "type": "ASN",
        "module": "asn",
        "data": {"asn": 64500, "subnet": "203.0.113.0/24", "name": "EXAMPLE-CDN", "country": "IN"},
    },
    {
        "type": "ASN",
        "module": "asn",
        "data": {"asn": "AS64501", "subnet": "198.51.100.0/24", "name": "EXAMPLE-HOSTING"},
    },
    {
        "type": "OPEN_TCP_PORT",
        "module": "internetdb",
        "data": "portal.au.bank.in:8443",
        "host": "portal.au.bank.in",
        "resolved_hosts": ["198.51.100.20"],
    },
    {
        "type": "OPEN_TCP_PORT",
        "module": "internetdb",
        "data": "198.51.100.20:22",
        "host": "198.51.100.20",
    },
    {
        "type": "TECHNOLOGY",
        "module": "internetdb",
        "data": {"host": "portal.au.bank.in", "technology": "cpe:/a:apache:tomcat:9.0.50"},
    },
    {
        "type": "URL_UNVERIFIED",
        "module": "wayback",
        "data": "https://portal.au.bank.in/login.jsp",
        "host": "portal.au.bank.in",
    },
    {
        "type": "AZURE_TENANT",
        "module": "azure_tenant",
        "data": {"domains": ["au.bank.in"], "tenant-ids": ["00000000-0000-0000-0000-000000000001"]},
    },
    {"type": "EMAIL_ADDRESS", "module": "emailformat", "data": "Security@AU.bank.in"},
    {
        "type": "CODE_REPOSITORY",
        "module": "github_org",
        "data": {"url": "https://github.com/example/bank"},
    },
    {"type": "DNS_NAME", "module": "crt", "data": "not a host!!"},
    {"type": "OPEN_TCP_PORT", "module": "internetdb", "data": "portal.au.bank.in:http"},
]


@pytest.fixture
def parsed() -> BbotParseResult:
    return parse_events(EVENTS, root_domains=["au.bank.in"])


def test_hosts_are_folded_with_records_and_sources(parsed: BbotParseResult) -> None:
    hosts = {h.fqdn: h for h in parsed.hosts}
    assert set(hosts) >= {
        "www.au.bank.in",
        "portal.au.bank.in",
        "au.bank.in",
        "bank-affiliate.example",
    }
    www = hosts["www.au.bank.in"]
    assert www.ip_addresses == ("203.0.113.10",)
    assert ("CNAME", "www.au.bank.in.cdn.example.net") in {
        (r.record_type, r.value) for r in www.records
    }
    assert "cdn-cloudflare" in www.tags
    assert www.sources == ("bbot:crt",)
    assert www.evidence[0].observed_at is not None


def test_in_scope_tag_added_for_root_subdomains(parsed: BbotParseResult) -> None:
    hosts = {h.fqdn: h for h in parsed.hosts}
    assert "in-scope" in hosts["portal.au.bank.in"].tags
    assert "in-scope" not in hosts["bank-affiliate.example"].tags
    assert "affiliate" in hosts["bank-affiliate.example"].tags


def test_asn_attached_by_longest_prefix(parsed: BbotParseResult) -> None:
    hosts = {h.fqdn: h for h in parsed.hosts}
    assert [a.number for a in hosts["www.au.bank.in"].asns] == ["AS64500"]
    assert hosts["portal.au.bank.in"].asns[0].org == "EXAMPLE-HOSTING"


def test_passive_ports_only_with_known_ip(parsed: BbotParseResult) -> None:
    hosts = {h.fqdn: h for h in parsed.hosts}
    ports = hosts["portal.au.bank.in"].ports
    assert [(p.ip, p.port, p.source) for p in ports] == [("198.51.100.20", 8443, "bbot:internetdb")]


def test_dns_security_raw_records_and_txt(parsed: BbotParseResult) -> None:
    hosts = {h.fqdn: h for h in parsed.hosts}
    bimi = hosts["default._bimi.au.bank.in"]
    assert bimi.records[0].value.startswith("v=BIMI1")
    apex = hosts["au.bank.in"]
    assert any(r.record_type == "TXT" and r.value.startswith("v=spf1") for r in apex.records)
    assert apex.azure_tenant_ids == ("00000000-0000-0000-0000-000000000001",)


def test_other_outputs(parsed: BbotParseResult) -> None:
    assert parsed.emails == ("security@au.bank.in",)
    assert parsed.code_repositories == ("https://github.com/example/bank",)
    assert parsed.technologies[0][:2] == ("portal.au.bank.in", "cpe:/a:apache:tomcat:9.0.50")
    hosts = {h.fqdn: h for h in parsed.hosts}
    assert hosts["portal.au.bank.in"].urls == ("https://portal.au.bank.in/login.jsp",)
    # SCAN event, invalid hostname, IP-only port without host, non-numeric port.
    assert parsed.skipped_events == 4


# ----------------------------------------------------------------------------- invocation


def test_built_invocation_passes_the_gate() -> None:
    gate = PolicyGate.from_path(POLICY, global_passive_only=True)
    inv = build_invocation(
        ["au.bank.in"], rules=gate.policy.bbot, output_dir="/scan/out", scan_name="run1"
    )
    decision = gate.check_bbot(inv)
    assert decision.passive_enforced
    argv = inv.to_argv()
    assert argv[argv.index("-rf") + 1] == "passive"
    assert "--no-deps" in argv
    assert "--strict-scope" in argv
    assert set(inv.modules) <= set(EXTRA_PASSIVE_MODULES)
    assert set(inv.modules) <= gate.policy.bbot.passive_module_allowlist
    # Round trip through the strict argv parser.
    assert gate.check_bbot(parse_bbot_argv(argv)).passive_enforced


def test_secrets_only_allowlisted_credential_fields(tmp_path: Path) -> None:
    secrets_file = tmp_path / "bbot_secrets.yml"
    secrets_file.write_text(
        "modules:\n"
        "  shodan_dns: {api_key: 'abc'}\n"
        "  passivetotal: {username: 'u', api_key: 'k', extra: 'x'}\n"
        "  nuclei: {api_key: 'never'}\n"
        "  virustotal: {api_key: ''}\n",
        encoding="utf-8",
    )
    gate = PolicyGate.from_path(POLICY, global_passive_only=True)
    secrets = load_bbot_secrets(secrets_file, allowlist=gate.policy.bbot.passive_module_allowlist)
    assert secrets.overrides == (
        ("modules.passivetotal.api_key", "k"),
        ("modules.passivetotal.username", "u"),
        ("modules.shodan_dns.api_key", "abc"),
    )
    inv = build_invocation(
        ["au.bank.in"], rules=gate.policy.bbot, output_dir="/o", scan_name="n", secrets=secrets
    )
    assert gate.check_bbot(inv).passive_enforced
    shown = " ".join(redacted_argv(inv.to_argv()))
    assert "abc" not in shown
    assert "modules.shodan_dns.api_key=***" in shown


def test_missing_secrets_file_means_no_keys(tmp_path: Path) -> None:
    assert load_bbot_secrets(tmp_path / "absent.yml", allowlist=["shodan_dns"]).overrides == ()
    assert load_bbot_secrets(None, allowlist=[]).configured_modules == ()


def test_output_file_location(tmp_path: Path) -> None:
    assert output_file(tmp_path, "run1") == tmp_path / "run1" / "output.json"
