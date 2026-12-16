"""Deterministic confidence tables for Phase 3 findings.

PRD T3.1 requires *deterministic* tech confidence in ``0.40-1.00``; T1.3 requires
an attribution confidence for shadow assets. Every value below is tagged in
``docs/Discovery And Intelligence.md``:

* ``[MEASURED]``: comes from the producing tool (e.g. a package manager's own
  inventory is authoritative for what is installed);
* ``[JUDGEMENT]``: our ordering of evidence strength, to be calibrated against
  analyst-verified labels by the Phase 4 Snorkel/SetFit pipeline.

Changing a value here changes stored confidences, so the table version is
recorded with every run (``CONFIDENCE_TABLE_VERSION``).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final

CONFIDENCE_TABLE_VERSION: Final = "2026-12-16.1"

TECH_MIN: Final = 0.40
TECH_MAX: Final = 1.00


class SourceLayer(StrEnum):
    """Where a technology detection came from, strongest first."""

    SBOM = "sbom"
    """CycloneDX from CI/CD, syft or cdxgen: the build's own dependency list."""
    HOST_INVENTORY = "host_inventory"
    """osquery package / process tables on the host."""
    RUNTIME_EBPF = "runtime_ebpf"
    """Coroot eBPF service map (observed running process / protocol)."""
    CLOUD_INVENTORY = "cloud_inventory"
    """cloudlist provider API (the cloud account says the service exists)."""
    HTTP_HEADER_VERSIONED = "http_header_versioned"
    """A response header naming product *and* version (e.g. ``Server: nginx/1.25.3``)."""
    DNS_CNAME = "dns_cname"
    """A CNAME into a provider's namespace (e.g. ``*.cloudfront.net``)."""
    ASN_REGISTRY = "asn_registry"
    """The IP sits in address space registered to the provider (RIR / ASN data)."""
    JS_LIBRARY_CONTENT = "js_library_content"
    """retire.js matched the script body or hash."""
    WAPPALYZER_LIVE = "wappalyzer_live"
    """wappalyzergo on a response praman fetched itself (lab scope only)."""
    WAPPALYZER_ARCHIVED = "wappalyzer_archived"
    """wappalyzergo on a third-party capture (urlscan.io, Wayback)."""
    JS_LIBRARY_URI = "js_library_uri"
    """retire.js matched only the script URL / filename."""
    PASSIVE_BANNER = "passive_banner"
    """A service banner from a passive dataset (Shodan InternetDB, etc.)."""


TECH_CONFIDENCE: Final[dict[SourceLayer, float]] = {
    SourceLayer.SBOM: 1.00,  # [MEASURED] build manifest is authoritative
    SourceLayer.HOST_INVENTORY: 0.98,  # [MEASURED] package DB on the host
    SourceLayer.RUNTIME_EBPF: 0.95,  # [JUDGEMENT] observed at runtime, product inferred
    SourceLayer.CLOUD_INVENTORY: 0.95,  # [MEASURED] provider API
    SourceLayer.HTTP_HEADER_VERSIONED: 0.90,  # [JUDGEMENT] headers can be spoofed/stale
    SourceLayer.DNS_CNAME: 0.90,  # [JUDGEMENT] CNAME into provider namespace
    SourceLayer.ASN_REGISTRY: 0.85,  # [JUDGEMENT] provider-owned IP space, service inferred
    SourceLayer.JS_LIBRARY_CONTENT: 0.85,  # [JUDGEMENT] content/hash signature
    SourceLayer.WAPPALYZER_LIVE: 0.80,  # [JUDGEMENT] pattern match, fresh response
    SourceLayer.WAPPALYZER_ARCHIVED: 0.75,  # [JUDGEMENT] pattern match, third-party capture
    SourceLayer.JS_LIBRARY_URI: 0.70,  # [JUDGEMENT] filename/version in URL only
    SourceLayer.PASSIVE_BANNER: 0.60,  # [JUDGEMENT] dataset may be weeks old
}

ARCHIVE_STALE_AFTER: Final = timedelta(days=180)
"""Captures older than this lose ``STALE_PENALTY`` (the site may have changed)."""
STALE_PENALTY: Final = 0.15  # [JUDGEMENT]


def tech_confidence(
    layer: SourceLayer,
    *,
    captured_at: datetime | None = None,
    now: datetime | None = None,
    corroborating_layers: Iterable[SourceLayer] = (),
) -> float:
    """Confidence for one detection.

    Starts from the layer's table value, subtracts the staleness penalty for old
    third-party captures, then takes the maximum with any corroborating layer
    that saw the *same* product and version (independent sources cannot make a
    detection less certain than its strongest witness). Always clamped to
    ``0.40-1.00`` as T3.1 requires.
    """
    value = TECH_CONFIDENCE[layer]
    if captured_at is not None and now is not None and now - captured_at > ARCHIVE_STALE_AFTER:
        value -= STALE_PENALTY
    for other in corroborating_layers:
        value = max(value, TECH_CONFIDENCE[other])
    return round(min(TECH_MAX, max(TECH_MIN, value)), 2)


# --------------------------------------------------------------------------- attribution (T1.3)

ATTRIBUTION_WEIGHTS: Final[dict[str, float]] = {
    # Host is a subdomain of a bank-registered domain: DNS delegation proves control.
    "registered_domain": 0.95,  # [JUDGEMENT]
    # Same Azure AD tenant ID as the bank's tenant.
    "azure_tenant": 0.90,  # [JUDGEMENT]
    # Certificate SAN list shared with a CMDB-registered asset.
    "cert_san_shared": 0.85,  # [JUDGEMENT]
    # Registrant organisation (reverse WHOIS) equals the bank's legal entity.
    "whois_org": 0.80,  # [JUDGEMENT]
    # Resolves into an IP or /24 that also hosts CMDB-registered assets.
    "shared_infrastructure": 0.60,  # [JUDGEMENT]
    # BBOT `affiliates` relation (shared registrant/NS/MX/SAN neighbourhood).
    "affiliate": 0.50,  # [JUDGEMENT]
    # Page structure similarity to a bank page; weight is scaled by the similarity.
    "dom_similarity": 0.60,  # [JUDGEMENT] multiplied by similarity in [0, 1]
    # Mentioned in bank code repositories or email addresses.
    "code_or_email_mention": 0.30,  # [JUDGEMENT]
}

SHADOW_ATTRIBUTION_THRESHOLD: Final = 0.60
"""Hosts below this are reported as *candidates*, not bank-owned shadow assets."""
# [JUDGEMENT] calibrate against analyst confirmations in Phase 4.

DOM_SIMILARITY_MIN: Final = 0.70
"""Similarity below this is not treated as evidence at all."""  # [JUDGEMENT]


def noisy_or(weights: Iterable[float]) -> float:
    """Combine independent evidence: ``1 - prod(1 - w_i)``.

    The same rule the risk-score spec uses for OR-combination (Frigault et al.
    2008). It assumes signals are independent, so callers must pass at most one
    signal per :class:`intel.models.SignalKind` (the strongest of that kind).
    """
    remaining = 1.0
    for w in weights:
        if not 0.0 <= w <= 1.0:
            raise ValueError(f"evidence weight must be within 0-1, got {w}")
        remaining *= 1.0 - w
    return round(1.0 - remaining, 4)


# --------------------------------------------------------------------------- shadow APIs (T2.2)

SHADOW_API_BASE_CONFIDENCE: Final = 0.90
"""Seen answering 2xx in allowed WAF traffic and absent from every spec."""  # [JUDGEMENT]
SHADOW_API_CODE_CONFIDENCE: Final = 0.97
"""As above, and Semgrep also found the route in source code."""  # [JUDGEMENT]
