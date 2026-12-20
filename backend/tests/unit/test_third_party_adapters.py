import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime

import httpx
import pytest

from adapters.base import CommandResult
from adapters.intelligence import ThirdPartyIntelAdapters
from app.config import REPO_ROOT, Settings
from workers.policy_gate import PolicyAuditEvent, PolicyGate, PolicyViolationError


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[PolicyAuditEvent] = []

    async def record(self, event: PolicyAuditEvent) -> None:
        self.events.append(event)


class FixtureRunner:
    def __init__(self) -> None:
        self.argv: list[tuple[str, ...]] = []

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 0,
    ) -> CommandResult:
        self.argv.append(tuple(argv))
        if argv[0] == "trufflehog":
            output = json.dumps(
                {
                    "DetectorName": "GitHub",
                    "Raw": (
                        "au.bank.in SIMULATED_FAKE_CANARY_NOT_VALID="
                        "ghp_0000000000000000000000000000000000000000"
                    ),
                    "SourceMetadata": {
                        "Data": {"Git": {"file": "README.txt", "commit": "simulated"}}
                    },
                }
            ).encode()
            return CommandResult(returncode=0, stdout=output, stderr=b"")
        return CommandResult(returncode=0, stdout=b"", stderr=b"")


async def test_mode_a_collects_redacted_leads_and_vendor_advisories() -> None:
    settings = Settings(
        sim_root=REPO_ROOT,
        vendor_catalog_path=REPO_ROOT / "sim" / "intel" / "vendors.json",
        code_leak_sources="sim_trufflehog://sim/intel/leak-seed",
        scanner_tool_timeout_seconds=10,
    )
    runner = FixtureRunner()
    audit = RecordingAudit()
    gate = PolicyGate.from_path(settings.target_policy_path, global_passive_only=True)
    async with httpx.AsyncClient() as http:
        adapters = ThirdPartyIntelAdapters(
            settings=settings,
            http=http,
            runner=runner,
            gate=gate,
            audit=audit,
            now=datetime(2026, 12, 18, tzinfo=UTC),
        )
        collected = await adapters.collect(("au.bank.in",))

    assert len(collected.leads) == 3
    assert all(lead.status.value == "LEAD_UNCORROBORATED" for lead in collected.leads)
    assert all("ghp_000" not in lead.evidence_excerpt for lead in collected.leads)
    assert len(collected.advisories) == 3
    assert collected.advisories[0].vendor_criticality.value == "critical"
    assert any(advisory.source == "status_page" for advisory in collected.advisories)
    assert collected.duplicate_rate == 0.0
    trufflehog_argv = next(argv for argv in runner.argv if argv[0] == "trufflehog")
    assert "--no-verification" in trufflehog_argv
    assert "verify" not in trufflehog_argv
    assert audit.events == []


async def test_live_ransomware_feed_is_gated_and_does_not_send_search_terms() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"victims": [{"victim": "au.bank.in"}]})

    settings = Settings(
        sim_root=REPO_ROOT,
        vendor_catalog_path=REPO_ROOT / "sim" / "intel" / "vendors.json",
        intel_source_allowlist="api.ransomware.live",
    )
    audit = RecordingAudit()
    gate = PolicyGate.from_path(settings.target_policy_path, global_passive_only=True)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapters = ThirdPartyIntelAdapters(
            settings=settings,
            http=http,
            runner=FixtureRunner(),
            gate=gate,
            audit=audit,
            now=datetime(2026, 12, 18, tzinfo=UTC),
        )
        leads = await adapters._ransomware(
            "ransomwarelive://https://api.ransomware.live/v2/recentvictims",
            ("au.bank.in",),
        )

    assert len(leads) == 1
    assert not requests[0].url.query
    assert audit.events[0].action == "policy.intel_feed.allow"


async def test_taxii_collection_paginates_through_gated_https_requests() -> None:
    requests: list[httpx.Request] = []
    pages = [
        httpx.Response(
            200, json={"objects": [{"type": "indicator", "name": "au.bank.in"}], "next": "page 2"}
        ),
        httpx.Response(200, json={"objects": [{"type": "indicator", "name": "au.bank.in"}]}),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return pages.pop(0)

    settings = Settings(
        threat_intel_source="taxii://https://taxii.example.test/collections/1/objects/",
        intel_source_allowlist="taxii.example.test",
        taxii_api_token="test-token",
    )
    audit = RecordingAudit()
    gate = PolicyGate.from_path(settings.target_policy_path, global_passive_only=True)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapters = ThirdPartyIntelAdapters(
            settings=settings,
            http=http,
            runner=FixtureRunner(),
            gate=gate,
            audit=audit,
            now=datetime(2026, 12, 18, tzinfo=UTC),
        )
        leads = await adapters._stix(("au.bank.in",))

    assert len(leads) == 2
    assert len(requests) == 2
    assert requests[0].headers["accept"] == "application/taxii+json;version=2.1"
    assert requests[0].headers["authorization"] == "Bearer test-token"
    assert requests[1].url.params["next"] == "page 2"
    assert len(audit.events) == 2


async def test_live_intel_feed_cannot_target_the_passive_bank_domain() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"victims": []})

    settings = Settings(
        sim_root=REPO_ROOT,
        vendor_catalog_path=REPO_ROOT / "sim" / "intel" / "vendors.json",
        intel_source_allowlist="au.bank.in",
    )
    audit = RecordingAudit()
    gate = PolicyGate.from_path(settings.target_policy_path, global_passive_only=True)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        adapters = ThirdPartyIntelAdapters(
            settings=settings,
            http=http,
            runner=FixtureRunner(),
            gate=gate,
            audit=audit,
            now=datetime(2026, 12, 18, tzinfo=UTC),
        )
        with pytest.raises(PolicyViolationError):
            await adapters._ransomware(
                "ransomwarelive://https://au.bank.in/v2/recentvictims",
                ("au.bank.in",),
            )

    assert requests == []
    assert audit.events[0].action == "policy.intel_feed.deny"
