"""T1.3 shadow-asset attribution.

A *shadow asset* is a host that passive discovery attributes to the bank but the
CMDB does not list. Attribution combines independent signals with noisy-OR
(``intel.confidence.noisy_or``), using at most one signal per kind (the
strongest) so the independence assumption is not violated by duplicates.

Signals (weights in ``intel.confidence.ATTRIBUTION_WEIGHTS``):

* registered_domain: subdomain of a bank-registered domain;
* azure_tenant: same Azure AD tenant ID as the bank;
* cert_san_shared: certificate SANs shared with a CMDB asset;
* whois_org: found through reverse WHOIS on the bank's registrant;
* shared_infrastructure: resolves into IP space hosting CMDB assets;
* affiliate: BBOT ``affiliates`` relation;
* dom_similarity: page structure similar to a bank page (scaled by similarity);
* code_or_email_mention: named in bank code repositories or email addresses.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence

from adapters.base import AssetRecord
from intel.confidence import (
    ATTRIBUTION_WEIGHTS,
    DOM_SIMILARITY_MIN,
    SHADOW_ATTRIBUTION_THRESHOLD,
    noisy_or,
)
from intel.models import (
    Attribution,
    AttributionSignal,
    CapturedResponse,
    Evidence,
    HostObservation,
    SignalKind,
    TlsCertificate,
)

_TAG = re.compile(r"<([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>")
_CLASS = re.compile(r"""class\s*=\s*["']([^"']+)["']""", re.I)
SHINGLE = 4


def dom_tokens(html: str) -> list[str]:
    """Structural tokens: tag names plus their CSS classes, in document order."""
    tokens: list[str] = []
    for match in _TAG.finditer(html[:400_000]):
        tag = match.group(1).lower()
        classes = _CLASS.search(match.group(2) or "")
        tokens.append(tag if not classes else f"{tag}.{'.'.join(sorted(classes.group(1).split()))}")
    return tokens


def dom_similarity(a: str, b: str) -> float:
    """Jaccard similarity of 4-token shingles of the two documents' structure."""
    ta, tb = dom_tokens(a), dom_tokens(b)
    sa = {tuple(ta[i : i + SHINGLE]) for i in range(max(0, len(ta) - SHINGLE + 1))}
    sb = {tuple(tb[i : i + SHINGLE]) for i in range(max(0, len(tb) - SHINGLE + 1))}
    if not sa or not sb:
        return 0.0
    return round(len(sa & sb) / len(sa | sb), 4)


def attribute(
    hosts: Sequence[HostObservation],
    cmdb: Sequence[AssetRecord],
    *,
    registered_domains: Sequence[str],
    certificates: Mapping[str, Sequence[TlsCertificate]] | None = None,
    captures: Sequence[CapturedResponse] = (),
    emails: Iterable[str] = (),
    code_repositories: Iterable[str] = (),
) -> list[Attribution]:
    """Attribution for every discovered host (DNS-security helper names excluded)."""
    roots = tuple(d.lower().rstrip(".") for d in registered_domains)
    cmdb_by_fqdn = {a.fqdn: a for a in cmdb}
    certs = certificates or {}

    host_by_fqdn = {h.fqdn: h for h in hosts}
    bank_ips = {a.ip_address for a in cmdb if a.ip_address}
    for fqdn in cmdb_by_fqdn:
        if fqdn in host_by_fqdn:
            bank_ips |= set(host_by_fqdn[fqdn].ip_addresses)
    bank_nets = {_net24(ip) for ip in bank_ips}
    bank_tenants = {
        t for h in hosts if h.fqdn in roots for t in h.azure_tenant_ids
    }  # tenant of the registered domain itself
    cmdb_sans = {san for fqdn in cmdb_by_fqdn for cert in certs.get(fqdn, ()) for san in cert.sans}
    bank_pages = [c for c in captures if c.fqdn in cmdb_by_fqdn and c.body]
    mention_text = " ".join([*emails, *code_repositories]).lower()

    results: list[Attribution] = []
    for host in hosts:
        if host.fqdn.startswith(("_dmarc.", "default._bimi.", "_smtp._tls.", "_mta-sts.")):
            continue
        found = _SignalSet()
        add = found.add

        root = next((r for r in roots if host.fqdn == r or host.fqdn.endswith("." + r)), None)
        if root is not None:
            add(SignalKind.REGISTERED_DOMAIN, ATTRIBUTION_WEIGHTS["registered_domain"],
                Evidence(source="dns", kind="registered_domain",
                         value=f"{host.fqdn} is within {root}"))  # fmt: skip
        tenants = bank_tenants & set(host.azure_tenant_ids)
        if tenants:
            add(SignalKind.AZURE_TENANT, ATTRIBUTION_WEIGHTS["azure_tenant"],
                Evidence(source="bbot:azure_tenant", kind="azure_tenant",
                         value=f"tenant {sorted(tenants)[0]}"))  # fmt: skip
        own_sans = {san for cert in certs.get(host.fqdn, ()) for san in cert.sans}
        shared = (own_sans & set(cmdb_by_fqdn)) | ({host.fqdn} & cmdb_sans)
        if shared and host.fqdn not in cmdb_by_fqdn:
            add(SignalKind.CERT_SAN_SHARED, ATTRIBUTION_WEIGHTS["cert_san_shared"],
                Evidence(source="tls", kind="certificate_san",
                         value=f"certificate shared with {sorted(shared)[0]}"))  # fmt: skip
        if any(s == "bbot:viewdns" for s in host.sources):
            add(SignalKind.WHOIS_ORG, ATTRIBUTION_WEIGHTS["whois_org"],
                Evidence(source="bbot:viewdns", kind="reverse_whois",
                         value=f"{host.fqdn} registered to the bank's registrant"))  # fmt: skip
        ips = set(host.ip_addresses)
        overlap = (ips & bank_ips) or {ip for ip in ips if _net24(ip) in bank_nets}
        if overlap and host.fqdn not in cmdb_by_fqdn:
            add(SignalKind.SHARED_INFRASTRUCTURE, ATTRIBUTION_WEIGHTS["shared_infrastructure"],
                Evidence(source="dns", kind="shared_ip_space",
                         value=f"{sorted(overlap)[0]} also serves CMDB assets"))  # fmt: skip
        if "affiliate" in host.tags:
            add(SignalKind.AFFILIATE, ATTRIBUTION_WEIGHTS["affiliate"],
                Evidence(source="bbot:affiliates", kind="affiliate", value=host.fqdn))  # fmt: skip
        for capture in (c for c in captures if c.fqdn == host.fqdn and c.body):
            for page in bank_pages:
                if page.fqdn == host.fqdn:
                    continue
                similarity = dom_similarity(capture.body, page.body)
                if similarity >= DOM_SIMILARITY_MIN:
                    add(SignalKind.DOM_SIMILARITY,
                        ATTRIBUTION_WEIGHTS["dom_similarity"] * similarity,
                        Evidence(source=capture.source, kind="dom_similarity",
                                 value=f"{similarity:.2f} similar to {page.fqdn}",
                                 observed_at=capture.captured_at,
                                 reference=capture.reference))  # fmt: skip
        if host.fqdn in mention_text:
            add(SignalKind.CODE_OR_EMAIL_MENTION, ATTRIBUTION_WEIGHTS["code_or_email_mention"],
                Evidence(source="bbot", kind="mention",
                         value=f"{host.fqdn} named in bank email/code data"))  # fmt: skip

        record = cmdb_by_fqdn.get(host.fqdn)
        confidence = noisy_or(s.weight for s in found.by_kind.values())
        results.append(
            Attribution(
                fqdn=host.fqdn,
                in_cmdb=record is not None,
                is_shadow=record is None and confidence >= SHADOW_ATTRIBUTION_THRESHOLD,
                confidence=1.0 if record is not None else confidence,
                signals=tuple(sorted(found.by_kind.values(), key=lambda s: -s.weight)),
                cmdb_application=record.application if record else None,
                business_unit=record.business_unit if record else None,
            )
        )
    return results


class _SignalSet:
    """Strongest signal per kind (keeps noisy-OR inputs independent)."""

    def __init__(self) -> None:
        self.by_kind: dict[SignalKind, AttributionSignal] = {}

    def add(self, kind: SignalKind, weight: float, evidence: Evidence) -> None:
        current = self.by_kind.get(kind)
        if current is None or weight > current.weight:
            self.by_kind[kind] = AttributionSignal(
                kind=kind, weight=round(weight, 4), evidence=evidence
            )


def _net24(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    prefix = 24 if addr.version == 4 else 64
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
