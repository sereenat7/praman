import json
from datetime import UTC, datetime

import pytest

from intel.third_party import (
    AdvisoryStatus,
    LeadStatus,
    VendorCriticality,
    deduplicate_leads,
    parse_csaf_document,
    parse_ransomware_claims,
    parse_status_page,
    parse_stix_bundle,
    parse_trufflehog_json,
    parse_vendor_rss,
)

NOW = datetime(2026, 12, 18, tzinfo=UTC)
TERMS = ("au.bank.in", "Example Bank")


def test_stix_parser_returns_only_targeted_uncorroborated_leads() -> None:
    leads = parse_stix_bundle(
        {
            "type": "bundle",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--1",
                    "name": "au.bank.in credential exposure",
                    "description": "Unverified threat report",
                    "modified": "2026-12-17T10:00:00Z",
                },
                {"type": "indicator", "id": "indicator--2", "name": "unrelated"},
            ],
        },
        terms=TERMS,
        source_ref="https://opencti.example.test",
        collected_at=NOW,
    )

    assert len(leads) == 1
    assert leads[0].status is LeadStatus.LEAD_UNCORROBORATED
    assert leads[0].matched_term == "au.bank.in"
    assert leads[0].observed_at.isoformat() == "2026-12-17T10:00:00+00:00"


def test_ransomware_parser_keeps_claim_as_lead_not_confirmed_finding() -> None:
    leads = parse_ransomware_claims(
        {"victims": [{"id": "42", "victim": "Example Bank", "date": "2026-12-17"}]},
        provider="ransomware_live",
        terms=TERMS,
        source_ref="https://api.ransomware.live/v2",
        collected_at=NOW,
    )

    assert len(leads) == 1
    assert leads[0].status is LeadStatus.LEAD_UNCORROBORATED
    assert leads[0].confidence < 0.5


def test_trufflehog_parser_redacts_raw_secret_and_requires_target_mention() -> None:
    lines = [
        json.dumps(
            {
                "DetectorName": "Generic",
                "Raw": "au.bank.in token=AKIAIOSFODNN7EXAMPLE",
                "SourceMetadata": {"Data": {"Git": {"file": "config.txt", "commit": "abc123"}}},
            }
        ),
        json.dumps({"DetectorName": "Generic", "Raw": "unrelated token=example"}),
    ]

    leads = parse_trufflehog_json(
        "\n".join(lines),
        terms=TERMS,
        source_ref="https://github.com/example/public-repo",
        collected_at=NOW,
        fingerprint_salt="unit-test-salt",
    )

    assert len(leads) == 1
    assert leads[0].secret_fingerprint is not None
    assert "AKIAIOS" not in leads[0].evidence_excerpt
    assert leads[0].status is LeadStatus.LEAD_UNCORROBORATED


def test_csaf_parser_preserves_vendor_criticality_and_advisory_status() -> None:
    advisory = parse_csaf_document(
        {
            "document": {
                "csaf_version": "2.1",
                "title": "Example Bank advisory",
                "tracking": {
                    "id": "ADV-1",
                    "initial_release_date": "2026-12-17T00:00:00Z",
                },
            },
            "product_tree": {
                "full_product_names": [{"product_id": "p1", "name": "Example Gateway 1"}]
            },
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-1234",
                    "product_status": {"known_affected": ["p1"], "fixed": ["p2"]},
                }
            ],
        },
        vendor="Example Bank",
        criticality=VendorCriticality.CRITICAL,
        source_ref="https://vendor.example.test/advisory.json",
        collected_at=NOW,
        signature_valid=True,
        hash_valid=True,
    )

    assert advisory.vendor_criticality is VendorCriticality.CRITICAL
    assert advisory.status is AdvisoryStatus.OPEN
    assert advisory.cve_ids == ("CVE-2026-1234",)
    assert advisory.affected_products == ("Example Gateway 1",)
    assert advisory.signature_valid
    assert advisory.hash_valid


def test_vendor_rss_parser_creates_deduplicable_advisories() -> None:
    xml = b"""<rss><channel><item><guid>advisory-1</guid><title>Security update</title>
    <description>Update the affected gateway.</description><link>https://vendor.example.test/a</link>
    <pubDate>Wed, 17 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>"""
    advisories = parse_vendor_rss(
        xml,
        vendor="Example Vendor",
        criticality=VendorCriticality.HIGH,
        source_ref="https://vendor.example.test/rss.xml",
        collected_at=NOW,
    )

    assert advisories[0].vendor_criticality is VendorCriticality.HIGH
    assert advisories[0].advisory_id == "advisory-1"
    assert advisories[0].signature_valid is False
    assert advisories[0].hash_valid is False


def test_status_page_incidents_normalize_to_vendor_advisories() -> None:
    (advisory,) = parse_status_page(
        {
            "incidents": [
                {
                    "id": "incident-1",
                    "name": "Gateway degradation",
                    "status": "resolved",
                    "created_at": "2026-12-17T10:00:00Z",
                    "shortlink": "https://status.vendor.example.test/incidents/incident-1",
                    "incident_updates": [{"body": "Resolved after maintenance."}],
                }
            ]
        },
        vendor="Example Vendor",
        criticality=VendorCriticality.CRITICAL,
        source_ref="https://status.vendor.example.test/api/v2/incidents.json",
        collected_at=NOW,
    )

    assert advisory.advisory_id == "incident-1"
    assert advisory.status is AdvisoryStatus.RESOLVED
    assert advisory.source == "status_page"
    assert advisory.summary == "Resolved after maintenance."


def test_deduplicate_leads_keeps_highest_confidence_and_reports_rate() -> None:
    leads = parse_ransomware_claims(
        [
            {"id": "same", "victim": "Example Bank"},
            {"id": "same", "victim": "Example Bank"},
        ],
        provider="ransomlook",
        terms=TERMS,
        source_ref="https://www.ransomlook.io/api",
        collected_at=NOW,
    )
    unique, duplicate_rate = deduplicate_leads(leads)

    assert len(unique) == 1
    assert duplicate_rate == pytest.approx(0.5)
