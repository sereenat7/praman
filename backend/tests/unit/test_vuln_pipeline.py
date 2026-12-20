from decimal import Decimal

from intel.models import Evidence
from vuln import dedup, dtrack, osv_malicious, reconcile, trivy
from vuln.models import Component, FindingKind, Observation, Source
from vuln.sbom import AssetComponent


def test_ossf_osv_fixture_matches_exact_sbom_component() -> None:
    record = osv_malicious.parse_record(
        {
            "id": "MAL-2026-0001",
            "summary": "Simulation package fixture",
            "affected": [
                {
                    "package": {
                        "ecosystem": "PyPI",
                        "name": "labbank-malicious-fixture",
                    },
                    "versions": ["1.0.0"],
                    "database_specific": {"source": "https://example.test/record"},
                }
            ],
        }
    )
    component = AssetComponent(
        fqdn="graphql.labbank.local",
        application="customer-graphql",
        component=Component(
            name="labbank-malicious-fixture",
            version="1.0.0",
            purl="pkg:pypi/labbank-malicious-fixture@1.0.0",
            ecosystem="PyPI",
        ),
        cpe=None,
        bom_reference="customer-graphql sha256=fixture",
        os_type=False,
    )

    findings = osv_malicious.match(osv_malicious.MaliciousIndex(record), [component])

    assert len(findings) == 1
    assert findings[0].kind is FindingKind.MALICIOUS_PACKAGE
    assert findings[0].identifier == "MAL-2026-0001"
    assert findings[0].confidence == 1.0
    assert findings[0].asset_fqdn == component.fqdn


def test_dtrack_os_finding_gets_backport_draft_not_suppression() -> None:
    report = trivy.parse(
        {
            "Metadata": {"OS": {"Family": "redhat", "Name": "Red Hat Enterprise Linux 8"}},
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Packages": [
                        {"Name": "openssl-libs", "Version": "1.1.1k", "Release": "7.el8_6"}
                    ],
                    "Vulnerabilities": [],
                }
            ],
        },
        hosts=["payments.labbank.local"],
        artifact="payments-service",
    )
    finding = Observation(
        kind=FindingKind.CVE,
        asset_fqdn="payments.labbank.local",
        component=Component(
            name="openssl-libs",
            version="1.1.1k-7.el8_6",
            purl="pkg:rpm/redhat/openssl-libs@1.1.1k",
        ),
        identifier="CVE-2022-0778",
        source=Source.DEPENDENCY_TRACK,
        confidence=0.85,
        evidence=(Evidence(source="dependency-track", kind="test", value="CVE"),),
    )

    result = reconcile.flag_backports([finding], report)[0]

    assert "backport_suspected" in result.flags
    assert result.vex_draft is not None
    assert result.vex_draft.state == "fixed"
    assert result.vex_draft.proposed_by == "trivy"


def test_dependency_track_license_and_dedup_preserve_evidence_and_rate() -> None:
    license_observations = dtrack.parse_violations(
        [
            {
                "type": "LICENSE",
                "policyCondition": {
                    "value": "AGPL-3.0-only",
                    "policy": {"name": "copyleft-review", "violationState": "WARN"},
                },
                "component": {
                    "name": "example",
                    "version": "1.0.0",
                    "purl": "pkg:pypi/example@1.0.0",
                    "resolvedLicense": {"licenseId": "AGPL-3.0-only"},
                },
            }
        ],
        hosts=["api.labbank.local"],
        project="api",
    )
    first = Observation(
        kind=FindingKind.CVE,
        asset_fqdn="api.labbank.local",
        component=Component(name="example", version="1.0.0"),
        identifier="CVE-2026-12345",
        source=Source.TRIVY,
        confidence=0.95,
        epss=Decimal("0.12"),
        evidence=(Evidence(source="trivy", kind="report", value="primary"),),
    )
    second = first.model_copy(
        update={
            "source": Source.DEPENDENCY_TRACK,
            "confidence": 0.85,
            "evidence": (Evidence(source="dependency-track", kind="report", value="secondary"),),
        }
    )

    assert len(license_observations) == 1
    assert license_observations[0].kind is FindingKind.LICENSE_VIOLATION
    result = dedup.deduplicate([second, *license_observations, first])
    cve = next(item for item in result.findings if item.kind is FindingKind.CVE)
    assert cve.primary_source is Source.TRIVY
    assert cve.duplicate_count == 1
    assert len(cve.evidence) == 2
    assert result.duplicate_rate() == Decimal("0.3333")


def test_trivy_config_argv_has_no_scanners_flag() -> None:
    # `trivy config` is misconfiguration-only; Trivy 0.76 rejects --scanners there
    # ("unknown flag"), which failed the live vulnerability scan.
    argv = trivy.config_argv("target-dir")
    assert "--scanners" not in argv
    assert argv[1] == "config"
    assert argv[-1] == "target-dir"
