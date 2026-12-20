"""Extract misconfiguration observations from already cached HTTP and DNS evidence."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import unquote, urlsplit

from intel.models import CapturedResponse, Evidence, HostObservation
from vuln import confidence
from vuln.models import FindingKind, Observation, Source

_SECURITY_HEADERS = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
)


def extract(
    captures: Sequence[CapturedResponse], hosts: Sequence[HostObservation]
) -> list[Observation]:
    """Analyze existing observations only; this function never performs network requests."""
    observations: list[Observation] = []
    seen: set[tuple[str, str, str]] = set()

    def add(
        *,
        host: str | None,
        location: str | None,
        identifier: str,
        title: str,
        evidence: Evidence,
        details: dict[str, str],
    ) -> None:
        key = (host or "", location or "", identifier)
        if key in seen:
            return
        seen.add(key)
        observations.append(
            Observation(
                kind=FindingKind.MISCONFIG,
                asset_fqdn=host,
                location=location,
                identifier=identifier,
                title=title,
                source=Source.FINGERPRINT,
                confidence=confidence.PASSIVE_MISCONFIG,
                severity="MEDIUM",
                evidence=(evidence,),
                details=details,
            )
        )

    for capture in captures:
        if capture.status is None or not 200 <= capture.status < 400:
            continue
        parsed = urlsplit(capture.url)
        for header, display in _SECURITY_HEADERS:
            if header == "strict-transport-security" and parsed.scheme.lower() != "https":
                continue
            if not capture.headers.get(header):
                add(
                    host=capture.fqdn,
                    location=None,
                    identifier=f"missing-{header}",
                    title=f"Missing {display} response header",
                    evidence=Evidence(
                        source=f"cached-http:{capture.source}",
                        kind="response_header",
                        value=f"HTTP {capture.status}; {display} was not present",
                        reference=capture.url,
                    ),
                    details={"header": header, "capture_source": capture.source},
                )
        path = unquote(parsed.path).lower()
        exposed = path in {"/.git", "/.git/config", "/.env"} or path.startswith("/.git/")
        if exposed:
            add(
                host=capture.fqdn,
                location=None,
                identifier="exposed-sensitive-path",
                title="Sensitive repository or environment path returned a successful response",
                evidence=Evidence(
                    source=f"cached-http:{capture.source}",
                    kind="cached_path_response",
                    value=f"HTTP {capture.status} {path}",
                    reference=capture.url,
                ),
                details={"path": path, "capture_source": capture.source},
            )

    for host in hosts:
        txt_records = [
            record
            for record in host.records
            if record.record_type == "TXT" and record.name == host.fqdn
        ]
        spf_records = []
        for record in txt_records:
            value = record.value.strip().strip('"')
            if value.lower().startswith("v=spf1"):
                spf_records.append(record)
            if value.lower().startswith("v=spf1") and "+all" in value.lower():
                add(
                    host=host.fqdn,
                    location=None,
                    identifier="permissive-spf",
                    title="SPF policy uses the permissive +all mechanism",
                    evidence=Evidence(
                        source="cached-dns",
                        kind="dns_txt",
                        value=value,
                        reference=record.name,
                    ),
                    details={"record_type": "SPF"},
                )
        if "cached-dns" in host.sources and not spf_records:
            add(
                host=host.fqdn,
                location=None,
                identifier="missing-spf",
                title="No SPF TXT record was observed in cached DNS evidence",
                evidence=Evidence(
                    source="cached-dns",
                    kind="dns_txt_absence",
                    value=f"No SPF TXT record observed for {host.fqdn}",
                    reference=host.fqdn,
                ),
                details={"record_type": "SPF", "evidence_scope": "cached_only"},
            )
        dmarc_name = f"_dmarc.{host.fqdn}"
        dmarc_records = []
        for record in host.records:
            value = record.value.strip().strip('"')
            directives = {
                item.strip().split("=", 1)[0].strip().lower(): item.strip().split("=", 1)[1].strip()
                for item in value.split(";")
                if "=" in item
            }
            if (
                record.record_type == "TXT"
                and record.name == dmarc_name
                and value.lower().startswith("v=dmarc1")
            ):
                dmarc_records.append(record)
                if directives.get("p") == "none":
                    add(
                        host=host.fqdn,
                        location=None,
                        identifier="dmarc-monitor-only",
                        title="DMARC policy is monitor-only (p=none)",
                        evidence=Evidence(
                            source="cached-dns",
                            kind="dns_txt",
                            value=value,
                            reference=record.name,
                        ),
                        details={"record_type": "DMARC"},
                    )
        if "cached-dns" in host.sources and not dmarc_records:
            add(
                host=host.fqdn,
                location=None,
                identifier="missing-dmarc",
                title="No DMARC TXT record was observed in cached DNS evidence",
                evidence=Evidence(
                    source="cached-dns",
                    kind="dns_txt_absence",
                    value=f"No DMARC TXT record observed for {dmarc_name}",
                    reference=dmarc_name,
                ),
                details={"record_type": "DMARC", "evidence_scope": "cached_only"},
            )
    return observations
