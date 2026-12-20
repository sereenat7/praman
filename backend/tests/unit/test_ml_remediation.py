from intel.models import Evidence
from ml.remediation import fallback
from vuln.models import (
    Finding,
    FindingKind,
    Source,
)


def test_malicious_package_fallback_does_not_claim_to_suppress_finding() -> None:
    finding = Finding(
        kind=FindingKind.MALICIOUS_PACKAGE,
        dedup_key="MALICIOUS_PACKAGE|api.example.test|pkg:pypi/example@1.0|MAL-1",
        asset_fqdn="api.example.test",
        location=None,
        component=None,
        identifier="MAL-1",
        title="Simulation fixture",
        primary_source=Source.OSSF_MALICIOUS,
        primary_confidence=1.0,
        sources=(Source.OSSF_MALICIOUS,),
        duplicate_count=0,
        severity="CRITICAL",
        cvss=(),
        epss=None,
        epss_percentile=None,
        kev=None,
        aliases=(),
        fixed_versions=(),
        recommended_version=None,
        flags=(),
        vex_draft=None,
        evidence=(Evidence(source="ossf", kind="osv_record", value="MAL-1"),),
        details={},
    )

    result = fallback(finding)

    assert result.generated_by == "rule"
    assert result.controls
    assert all("suppress" not in control.lower() for control in result.controls)
