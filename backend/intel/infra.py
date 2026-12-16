"""T1.2 infrastructure and edge mapping from passive data.

Inputs are BBOT host observations (DNS, ASN, passive ports), third-party
captures (response headers, TLS from urlscan.io) and the cloud-inventory feed.
Nothing here sends traffic. Provider identification uses published namespaces
(CNAME suffixes), ASN organisation names and response-header signatures.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from adapters.base import CloudResource
from intel.models import (
    AsnInfo,
    CapturedResponse,
    DnsSecurity,
    Evidence,
    HostObservation,
    InfraProfile,
    IpProfile,
    TlsCertificate,
)


@dataclass(frozen=True)
class Provider:
    name: str
    cdn: bool = False
    waf: bool = False
    cloud: bool = False


# CNAME suffix -> provider. Suffixes are the providers' documented service domains.
CNAME_SIGNATURES: Final[tuple[tuple[str, Provider], ...]] = (
    ("cloudfront.net", Provider("Amazon CloudFront", cdn=True, cloud=True)),
    ("elb.amazonaws.com", Provider("AWS Elastic Load Balancing", cloud=True)),
    ("s3.amazonaws.com", Provider("Amazon S3", cloud=True)),
    ("awsglobalaccelerator.com", Provider("AWS Global Accelerator", cloud=True)),
    ("akamaiedge.net", Provider("Akamai", cdn=True)),
    ("edgekey.net", Provider("Akamai", cdn=True)),
    ("edgesuite.net", Provider("Akamai", cdn=True)),
    ("akamaized.net", Provider("Akamai", cdn=True)),
    ("cdn.cloudflare.net", Provider("Cloudflare", cdn=True)),
    ("fastly.net", Provider("Fastly", cdn=True)),
    ("fastlylb.net", Provider("Fastly", cdn=True)),
    ("azureedge.net", Provider("Azure CDN", cdn=True, cloud=True)),
    ("azurefd.net", Provider("Azure Front Door", cdn=True, waf=True, cloud=True)),
    ("trafficmanager.net", Provider("Azure Traffic Manager", cloud=True)),
    ("cloudapp.azure.com", Provider("Microsoft Azure", cloud=True)),
    ("azurewebsites.net", Provider("Azure App Service", cloud=True)),
    ("appspot.com", Provider("Google App Engine", cloud=True)),
    ("googleusercontent.com", Provider("Google Cloud", cloud=True)),
    ("incapdns.net", Provider("Imperva", cdn=True, waf=True)),
    ("sucuri.net", Provider("Sucuri", waf=True, cdn=True)),
    ("edgecastcdn.net", Provider("Edgio", cdn=True)),
    ("herokudns.com", Provider("Heroku", cloud=True)),
)

# ASN organisation keyword -> provider (upper-case match on the registry name).
ASN_SIGNATURES: Final[tuple[tuple[str, Provider], ...]] = (
    ("CLOUDFLARE", Provider("Cloudflare", cdn=True)),
    ("AKAMAI", Provider("Akamai", cdn=True)),
    ("FASTLY", Provider("Fastly", cdn=True)),
    ("INCAPSULA", Provider("Imperva", cdn=True, waf=True)),
    ("AMAZON", Provider("Amazon Web Services", cloud=True)),
    ("MICROSOFT", Provider("Microsoft Azure", cloud=True)),
    ("GOOGLE", Provider("Google Cloud", cloud=True)),
    ("ORACLE", Provider("Oracle Cloud", cloud=True)),
    ("DIGITALOCEAN", Provider("DigitalOcean", cloud=True)),
)

# Response-header signatures: (header, value regex or None for presence) -> provider.
HEADER_SIGNATURES: Final[tuple[tuple[str, re.Pattern[str] | None, Provider], ...]] = (
    ("cf-ray", None, Provider("Cloudflare", cdn=True, waf=True)),
    ("server", re.compile(r"^cloudflare", re.I), Provider("Cloudflare", cdn=True, waf=True)),
    ("x-amz-cf-id", None, Provider("Amazon CloudFront", cdn=True, cloud=True)),
    ("server", re.compile(r"AkamaiGHost", re.I), Provider("Akamai", cdn=True)),
    ("x-akamai-transformed", None, Provider("Akamai", cdn=True)),
    ("x-iinfo", None, Provider("Imperva", cdn=True, waf=True)),
    ("x-cdn", re.compile(r"incapsula|imperva", re.I), Provider("Imperva", cdn=True, waf=True)),
    ("x-sucuri-id", None, Provider("Sucuri", waf=True, cdn=True)),
    ("x-azure-ref", None, Provider("Azure Front Door", cdn=True, waf=True, cloud=True)),
    ("x-served-by", re.compile(r"cache-", re.I), Provider("Fastly", cdn=True)),
    ("server", re.compile(r"BigIP|BIG-IP", re.I), Provider("F5 BIG-IP", waf=True)),
    ("x-waf-event-info", None, Provider("Generic WAF", waf=True)),
)


@dataclass(frozen=True)
class ProviderHit:
    provider: Provider
    evidence: Evidence
    via: str
    """``cname`` | ``asn`` | ``header`` | ``tag`` | ``cloud_inventory``."""


def providers_for(
    host: HostObservation,
    captures: Sequence[CapturedResponse] = (),
    cloud: Sequence[CloudResource] = (),
) -> list[ProviderHit]:
    hits: list[ProviderHit] = []
    for record in host.records:
        if record.record_type != "CNAME":
            continue
        target = record.value.lower().rstrip(".")
        for suffix, provider in CNAME_SIGNATURES:
            if target == suffix or target.endswith("." + suffix):
                hits.append(
                    ProviderHit(
                        provider, _ev("dns", "cname", f"{host.fqdn} CNAME {target}"), "cname"
                    )
                )
    for asn in host.asns:
        org = (asn.org or "").upper()
        for keyword, provider in ASN_SIGNATURES:
            if keyword in org:
                hits.append(
                    ProviderHit(provider, _ev("asn", "asn_org", f"{asn.number} {asn.org}"), "asn")
                )
    for tag in host.tags:
        kind, _, name = tag.partition("-")
        if kind in {"cdn", "cloud", "waf"} and name:
            provider = Provider(
                name.replace("_", " ").title(),
                cdn=kind == "cdn",
                cloud=kind == "cloud",
                waf=kind == "waf",
            )
            hits.append(ProviderHit(provider, _ev("bbot", "tag", tag), "tag"))
    for capture in captures:
        for header, pattern, provider in HEADER_SIGNATURES:
            value = capture.headers.get(header)
            if value is None or (pattern is not None and not pattern.search(value)):
                continue
            hits.append(
                ProviderHit(
                    provider,
                    Evidence(
                        source=capture.source,
                        kind="http_header",
                        value=f"{header}: {value}",
                        observed_at=capture.captured_at,
                        reference=capture.reference,
                    ),
                    "header",
                )
            )
    ips = set(host.ip_addresses)
    for resource in cloud:
        if resource.public_ipv4 in ips or (resource.dns_name or "").lower() == host.fqdn:
            hits.append(
                ProviderHit(
                    Provider(_cloud_name(resource.provider), cloud=True),
                    _ev(
                        "cloud_inventory",
                        "cloud_resource",
                        f"{resource.provider} account {resource.account_id} "
                        f"{resource.service or ''} {resource.public_ipv4 or ''}".strip(),
                    ),
                    "cloud_inventory",
                )
            )
    return hits


def _pick(hits: Iterable[ProviderHit], attr: str) -> ProviderHit | None:
    order = {"cloud_inventory": 0, "cname": 1, "header": 2, "asn": 3, "tag": 4}
    candidates = [h for h in hits if getattr(h.provider, attr)]
    return min(candidates, key=lambda h: order[h.via], default=None)


# --------------------------------------------------------------------------- DNS security


def dns_security(domain: str, hosts: Mapping[str, HostObservation]) -> DnsSecurity:
    """SPF, DMARC, BIMI, TLS-RPT, MTA-STS, CAA and MX for a registered domain."""

    def txt(name: str, prefix: str) -> str | None:
        host = hosts.get(name)
        if host is None:
            return None
        for record in host.records:
            if record.record_type == "TXT" and record.value.strip('"').lower().startswith(prefix):
                return record.value.strip('"')
        return None

    apex = hosts.get(domain)
    dmarc = txt(f"_dmarc.{domain}", "v=dmarc1")
    policy = None
    if dmarc:
        match = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc, re.I)
        policy = match.group(1).lower() if match else None
    return DnsSecurity(
        spf=txt(domain, "v=spf1"),
        dmarc=dmarc,
        dmarc_policy=policy,
        bimi=txt(f"default._bimi.{domain}", "v=bimi1"),
        tls_rpt=txt(f"_smtp._tls.{domain}", "v=tlsrptv1"),
        mta_sts=txt(f"_mta-sts.{domain}", "v=stsv1"),
        caa=tuple(
            sorted(r.value for r in (apex.records if apex else ()) if r.record_type == "CAA")
        ),
        mx=tuple(sorted(r.value for r in (apex.records if apex else ()) if r.record_type == "MX")),
    )


# --------------------------------------------------------------------------- profiles


_DNS_SECURITY_LABELS = ("_dmarc.", "default._bimi.", "_smtp._tls.", "_mta-sts.")


def build_profiles(
    hosts: Sequence[HostObservation],
    *,
    registered_domains: Sequence[str],
    captures: Sequence[CapturedResponse] = (),
    certificates: Mapping[str, Sequence[TlsCertificate]] | None = None,
    cloud: Sequence[CloudResource] = (),
) -> list[InfraProfile]:
    """One :class:`InfraProfile` per discovered host (DNS-security helper names excluded)."""
    by_name = {h.fqdn: h for h in hosts}
    captures_by_host: dict[str, list[CapturedResponse]] = {}
    for capture in captures:
        captures_by_host.setdefault(capture.fqdn, []).append(capture)
    certs = certificates or {}

    profiles: list[InfraProfile] = []
    for host in hosts:
        if host.fqdn.startswith(_DNS_SECURITY_LABELS):
            continue
        hits = providers_for(host, captures_by_host.get(host.fqdn, ()), cloud)
        cdn, waf, cloud_hit = _pick(hits, "cdn"), _pick(hits, "waf"), _pick(hits, "cloud")
        ips = []
        for address in host.ip_addresses:
            addr = ipaddress.ip_address(address)
            asn = _asn_for(addr, host.asns)
            ips.append(
                IpProfile(
                    address=address,
                    version=addr.version,
                    asn=asn,
                    cloud_provider=cloud_hit.provider.name if cloud_hit else None,
                    cdn=cdn.provider.name if cdn else None,
                    ports=tuple(p for p in host.ports if p.ip == address),
                )
            )
        evidence = [h.evidence for h in (cdn, waf, cloud_hit) if h is not None]
        profiles.append(
            InfraProfile(
                fqdn=host.fqdn,
                ips=tuple(ips),
                cnames=tuple(sorted(r.value for r in host.records if r.record_type == "CNAME")),
                cdn=cdn.provider.name if cdn else None,
                waf=waf.provider.name if waf else None,
                cloud_provider=cloud_hit.provider.name if cloud_hit else None,
                dns_security=(
                    dns_security(host.fqdn, by_name) if host.fqdn in registered_domains else None
                ),
                certificates=tuple(certs.get(host.fqdn, ())),
                evidence=tuple(evidence),
            )
        )
    return profiles


def _asn_for(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address, asns: Sequence[AsnInfo]
) -> AsnInfo | None:
    """The ASN whose announced subnet contains ``addr`` (longest prefix wins)."""
    best: tuple[int, AsnInfo] | None = None
    for asn in asns:
        if not asn.subnet:
            continue
        try:
            net = ipaddress.ip_network(asn.subnet, strict=False)
        except ValueError:
            continue
        if (
            net.version == addr.version
            and addr in net
            and (best is None or net.prefixlen > best[0])
        ):
            best = (net.prefixlen, asn)
    if best is not None:
        return best[1]
    return asns[0] if len(asns) == 1 and not asns[0].subnet else None


def _ev(source: str, kind: str, value: str) -> Evidence:
    return Evidence(source=source, kind=kind, value=value)


def _cloud_name(provider: str) -> str:
    return {
        "aws": "Amazon Web Services",
        "gcp": "Google Cloud",
        "azure": "Microsoft Azure",
        "oci": "Oracle Cloud",
        "do": "DigitalOcean",
    }.get(provider.lower(), provider)
