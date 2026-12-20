from datetime import UTC, datetime

from intel.models import CapturedResponse, DnsRecord, HostObservation
from vuln.models import FindingKind
from vuln.passive_misconfig import extract


def test_extract_uses_only_cached_http_and_dns_evidence() -> None:
    now = datetime.now(UTC)
    captures = [
        CapturedResponse(
            url="https://api.example.test/",
            fqdn="api.example.test",
            captured_at=now,
            source="urlscan",
            status=200,
            headers={},
        ),
        CapturedResponse(
            url="https://api.example.test/.env",
            fqdn="api.example.test",
            captured_at=now,
            source="archive",
            status=200,
        ),
        CapturedResponse(
            url="https://api.example.test/.env.example",
            fqdn="api.example.test",
            captured_at=now,
            source="archive",
            status=200,
        ),
    ]
    hosts = [
        HostObservation(
            fqdn="api.example.test",
            sources=("cached-dns",),
            records=(
                DnsRecord(
                    name="api.example.test",
                    record_type="TXT",
                    value='"v=spf1 +all"',
                ),
                DnsRecord(
                    name="_dmarc.api.example.test",
                    record_type="TXT",
                    value='"v=DMARC1; p=none"',
                ),
            ),
        )
    ]

    findings = extract(captures, hosts)

    identifiers = {finding.identifier for finding in findings}
    assert identifiers == {
        "missing-strict-transport-security",
        "missing-content-security-policy",
        "missing-x-frame-options",
        "exposed-sensitive-path",
        "permissive-spf",
        "dmarc-monitor-only",
    }
    assert all(finding.kind is FindingKind.MISCONFIG for finding in findings)
    exposed = next(item for item in findings if item.identifier == "exposed-sensitive-path")
    assert exposed.evidence[0].reference == "https://api.example.test/.env"


def test_extract_reports_missing_dns_policies_only_from_cached_dns() -> None:
    host = HostObservation(fqdn="api.example.test", sources=("cached-dns",))

    findings = extract([], [host])

    assert {finding.identifier for finding in findings} == {"missing-spf", "missing-dmarc"}
    assert all(finding.evidence[0].kind == "dns_txt_absence" for finding in findings)


def test_dmarc_subdomain_policy_is_not_mistaken_for_the_domain_policy() -> None:
    host = HostObservation(
        fqdn="api.example.test",
        sources=("cached-dns",),
        records=(
            DnsRecord(
                name="_dmarc.api.example.test",
                record_type="TXT",
                value='"v=DMARC1; p=reject; sp=none"',
            ),
        ),
    )

    findings = extract([], [host])

    assert "dmarc-monitor-only" not in {finding.identifier for finding in findings}
