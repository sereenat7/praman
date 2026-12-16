"""T1.2 infrastructure profiles and T1.3 shadow-asset attribution (synthetic BBOT data)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from adapters.base import AssetRecord, CloudResource, Provenance, SourceKind
from adapters.mode_a_sim import SimCsvAssetAdapter
from intel.attribution import attribute, dom_similarity, dom_tokens
from intel.bbot import parse_events
from intel.confidence import ATTRIBUTION_WEIGHTS, noisy_or
from intel.infra import build_profiles, dns_security
from intel.models import CapturedResponse, DnsRecord, HostObservation, SignalKind, TlsCertificate
from tests.unit.adapter_fixtures import FIXED_NOW, build, make_context
from tests.unit.test_intel_bbot import EVENTS

DMARC_EVENTS = [
    {
        "type": "RAW_DNS_RECORD",
        "module": "dnstlsrpt",
        "data": {
            "host": "_smtp._tls.au.bank.in",
            "type": "TXT",
            "answer": "v=TLSRPTv1; rua=mailto:x",
        },
    },
    {
        "type": "DNS_NAME",
        "module": "TARGET",
        "data": "_dmarc.au.bank.in",
        "dns_children": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@au.bank.in"]},
    },
]


@pytest.fixture
def hosts() -> list[HostObservation]:
    return list(parse_events([*EVENTS, *DMARC_EVENTS], root_domains=["au.bank.in"]).hosts)


@pytest.fixture
async def cmdb() -> list[AssetRecord]:
    return await build(
        SimCsvAssetAdapter, "sim_csv://sim/data/cmdb_assets.csv", make_context()
    ).collect()


def capture(fqdn: str, headers: dict[str, str], body: str = "") -> CapturedResponse:
    return CapturedResponse(
        url=f"https://{fqdn}/",
        fqdn=fqdn,
        captured_at=datetime(2026, 11, 30, tzinfo=UTC),
        source="urlscan",
        headers=headers,
        body=body,
        reference="https://urlscan.io/result/x/",
    )


# ----------------------------------------------------------------------------- T1.2


def test_dns_security_records(hosts: list[HostObservation]) -> None:
    sec = dns_security("au.bank.in", {h.fqdn: h for h in hosts})
    assert sec.spf == "v=spf1 include:_spf.example.net -all"
    assert sec.dmarc_policy == "reject"
    assert sec.bimi is not None
    assert sec.bimi.startswith("v=BIMI1")
    assert sec.tls_rpt is not None
    assert sec.mx == ("mx1.example.net",)
    assert sec.mta_sts is None


def test_profiles_detect_cdn_cloud_waf(hosts: list[HostObservation]) -> None:
    cloud = [
        CloudResource(
            provenance=Provenance(
                adapter="t",
                source_kind=SourceKind.SIM,
                source="t",
                fetched_at=FIXED_NOW,
                confidence=1,
            ),
            provider="aws",
            account_id="111111111111",
            service="ec2",
            public=True,
            public_ipv4="198.51.100.20",
        )
    ]
    profiles = {
        p.fqdn: p
        for p in build_profiles(
            hosts,
            registered_domains=["au.bank.in"],
            captures=[capture("portal.au.bank.in", {"server": "BigIP"})],
            cloud=cloud,
            certificates={
                "portal.au.bank.in": [TlsCertificate(issuer="Example CA", source="urlscan")]
            },
        )
    }
    assert "_dmarc.au.bank.in" not in profiles
    www = profiles["www.au.bank.in"]
    assert www.cdn == "Cloudflare"  # from BBOT cdn-cloudflare tag
    portal = profiles["portal.au.bank.in"]
    assert portal.cloud_provider == "Amazon Web Services"  # cloud inventory beats ASN
    assert portal.waf == "F5 BIG-IP"
    assert portal.ips[0].asn is not None
    assert portal.ips[0].asn.number == "AS64501"
    assert portal.ips[0].ports[0].port == 8443
    assert portal.certificates[0].issuer == "Example CA"
    assert profiles["au.bank.in"].dns_security is not None
    assert www.dns_security is None


def test_cname_signature() -> None:
    host = HostObservation(
        fqdn="cdn.au.bank.in",
        sources=("bbot:crt",),
        records=(
            DnsRecord(name="cdn.au.bank.in", record_type="CNAME", value="d111.cloudfront.net"),
        ),
    )
    profile = build_profiles([host], registered_domains=["au.bank.in"])[0]
    assert profile.cdn == "Amazon CloudFront"
    assert profile.cloud_provider == "Amazon CloudFront"
    assert profile.evidence[0].value == "cdn.au.bank.in CNAME d111.cloudfront.net"


# ----------------------------------------------------------------------------- T1.3


async def test_cmdb_hosts_are_not_shadow(
    hosts: list[HostObservation], cmdb: list[AssetRecord]
) -> None:
    result = {a.fqdn: a for a in attribute(hosts, cmdb, registered_domains=["au.bank.in"])}
    www = result["www.au.bank.in"]
    assert www.in_cmdb
    assert not www.is_shadow
    assert www.confidence == 1.0
    assert www.business_unit == "Digital Channels"


async def test_uncatalogued_bank_subdomain_is_shadow(
    hosts: list[HostObservation], cmdb: list[AssetRecord]
) -> None:
    result = {a.fqdn: a for a in attribute(hosts, cmdb, registered_domains=["au.bank.in"])}
    portal = result["portal.au.bank.in"]
    assert not portal.in_cmdb
    assert portal.is_shadow
    assert portal.signals[0].kind is SignalKind.REGISTERED_DOMAIN
    assert portal.primary_source == "registered_domain"
    assert portal.confidence == pytest.approx(ATTRIBUTION_WEIGHTS["registered_domain"])


async def test_affiliate_alone_is_candidate_not_shadow(
    hosts: list[HostObservation], cmdb: list[AssetRecord]
) -> None:
    result = {a.fqdn: a for a in attribute(hosts, cmdb, registered_domains=["au.bank.in"])}
    affiliate = result["bank-affiliate.example"]
    assert affiliate.confidence == pytest.approx(ATTRIBUTION_WEIGHTS["affiliate"])
    assert not affiliate.is_shadow  # 0.50 < 0.60: reported as a candidate only
    assert [s.kind for s in affiliate.signals] == [SignalKind.AFFILIATE]


async def test_signals_combine_by_noisy_or(
    hosts: list[HostObservation], cmdb: list[AssetRecord]
) -> None:
    bank_page = "<html>" + "<div class='hero brand'><a class='btn'>x</a></div>" * 30 + "</html>"
    lookalike = bank_page.replace("x</a>", "y</a>")
    result = {
        a.fqdn: a
        for a in attribute(
            hosts,
            cmdb,
            registered_domains=["au.bank.in"],
            captures=[
                capture("www.au.bank.in", {}, bank_page),
                capture("bank-affiliate.example", {}, lookalike),
            ],
            emails=["ops@bank-affiliate.example"],
        )
    }
    affiliate = result["bank-affiliate.example"]
    kinds = {s.kind for s in affiliate.signals}
    assert kinds == {
        SignalKind.AFFILIATE,
        SignalKind.DOM_SIMILARITY,
        SignalKind.CODE_OR_EMAIL_MENTION,
    }
    assert affiliate.confidence == pytest.approx(noisy_or(s.weight for s in affiliate.signals))
    assert affiliate.confidence > ATTRIBUTION_WEIGHTS["affiliate"]
    assert affiliate.is_shadow  # corroborated beyond the threshold


async def test_unrelated_host_has_no_signals(cmdb: list[AssetRecord]) -> None:
    stray = HostObservation(fqdn="unrelated.example.org", sources=("bbot:crt",))
    result = attribute([stray], cmdb, registered_domains=["au.bank.in"])
    assert result[0].confidence == 0.0
    assert not result[0].is_shadow


def test_noisy_or_rejects_bad_weights() -> None:
    assert noisy_or([]) == 0.0
    assert noisy_or([0.5, 0.5]) == 0.75
    with pytest.raises(ValueError, match="within 0-1"):
        noisy_or([1.2])


def test_dom_similarity_bounds() -> None:
    page = "<html><body>" + "<p class='a'>t</p><span>u</span>" * 10 + "</body></html>"
    assert dom_similarity(page, page) == 1.0
    assert dom_similarity(page, "<html></html>") == 0.0
    assert dom_tokens("<DIV class='b a'>")[0] == "div.a.b"
