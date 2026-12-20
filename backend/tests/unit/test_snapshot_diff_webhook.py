"""AC-5: two consecutive snapshots produce an exact structural diff and a webhook payload."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from decimal import Decimal

import httpx
import pytest

from app.config import REPO_ROOT
from snapshots.diff import (
    ChangeType,
    DiffRecord,
    EntityType,
    Snapshot,
    count_by_type,
    diff_snapshots,
)
from snapshots.webhook import WebhookTarget, build_payload, dispatch, payload_sha256
from workers.policy_gate import (
    PolicyAuditEvent,
    PolicyGate,
    PolicyViolationError,
    ViolationCode,
)

D = Decimal
POLICY_PATH = REPO_ROOT / "infra" / "target_policy.yml"
NOW = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class Sink:
    def __init__(self) -> None:
        self.events: list[PolicyAuditEvent] = []

    async def record(self, event: PolicyAuditEvent) -> None:
        self.events.append(event)


def _snapshot(**by_type: dict[str, dict[str, object]]) -> Snapshot:
    return Snapshot({EntityType(name): entities for name, entities in by_type.items()})


BEFORE = _snapshot(
    asset={"www.au.bank.in": {"environment": "Prod", "internet_facing": True}},
    finding={"app|CVE-2021-1": {"tier": "Attend", "expected_risk": D("10.0"), "status": "Open"}},
    lead={"lead-a": {"status": "LEAD_UNCORROBORATED"}},
    vendor_advisory={"adv-1": {"status": "OPEN", "title": "Old"}},
)
AFTER = _snapshot(
    asset={
        "www.au.bank.in": {"environment": "Prod", "internet_facing": True},
        "new.au.bank.in": {"environment": "Dev", "internet_facing": True},
    },
    finding={
        "app|CVE-2021-1": {"tier": "Attend", "expected_risk": D("10.4"), "status": "Open"},
        "app|CVE-2026-9": {"tier": "Act", "expected_risk": D("25"), "status": "Open"},
    },
    lead={"lead-a": {"status": "LEAD_UNCORROBORATED"}, "lead-b": {"status": "LEAD_UNCORROBORATED"}},
    vendor_advisory={"adv-1": {"status": "OPEN", "title": "Old"}, "adv-2": {"status": "OPEN"}},
)


def _as_tuples(records: list[DiffRecord]) -> list[tuple[str, str, str]]:
    return [(r.entity_type.value, r.change_type.value, r.entity) for r in records]


def test_new_subdomain_cve_lead_and_advisory_are_each_reported_exactly_once() -> None:
    records = diff_snapshots(BEFORE, AFTER)
    assert _as_tuples(records) == [
        ("asset", "ADDED", "new.au.bank.in"),
        ("finding", "ADDED", "app|CVE-2026-9"),
        ("lead", "ADDED", "lead-b"),
        ("vendor_advisory", "ADDED", "adv-2"),
    ]


def test_small_risk_drift_is_not_a_change_but_a_tier_change_or_big_move_is() -> None:
    drift = _snapshot(finding={"f": {"tier": "Act", "expected_risk": D("10.4")}})
    base = _snapshot(finding={"f": {"tier": "Act", "expected_risk": D("10.0")}})
    assert diff_snapshots(base, drift) == []
    moved = _snapshot(finding={"f": {"tier": "Act", "expected_risk": D("11.0")}})
    assert _as_tuples(diff_snapshots(base, moved)) == [("finding", "MODIFIED", "f")]
    retiered = _snapshot(finding={"f": {"tier": "Attend", "expected_risk": D("10.0")}})
    record = diff_snapshots(base, retiered)[0]
    assert record.summary["changed_fields"] == ["tier"]
    assert record.summary["before"] == {"tier": "Act"}
    assert record.summary["after"] == {"tier": "Attend"}


def test_removed_and_modified_entities() -> None:
    before = _snapshot(api={"a /v1": {"is_shadow": False}, "a /v2": {"is_shadow": False}})
    after = _snapshot(api={"a /v1": {"is_shadow": True}})
    assert _as_tuples(diff_snapshots(before, after)) == [
        ("api", "REMOVED", "a /v2"),
        ("api", "MODIFIED", "a /v1"),
    ]


def test_no_previous_snapshot_means_no_baseline_diff_and_identical_inputs_give_no_diff() -> None:
    assert diff_snapshots(None, AFTER) == []
    assert diff_snapshots(AFTER, AFTER) == []


def test_diff_is_deterministic_and_counts_by_type() -> None:
    assert diff_snapshots(BEFORE, AFTER) == diff_snapshots(BEFORE, AFTER)
    counts = count_by_type(diff_snapshots(BEFORE, AFTER))
    assert counts["asset"] == {"ADDED": 1, "REMOVED": 0, "MODIFIED": 0}
    assert counts["lead"]["ADDED"] == 1


def test_payloads_use_names_only_and_cover_every_target_kind() -> None:
    records = diff_snapshots(BEFORE, AFTER)
    siem = build_payload(
        "siem", run_label="2026-12-20 09:00 UTC", records=records, generated_at=NOW
    )
    assert siem["event"] == "snapshot_diff"
    assert siem["total_changes"] == 4
    assert len(siem["changes"]) == 4
    assert not UUID_RE.search(json.dumps(siem))
    jira = build_payload("jira", run_label="r", records=records, generated_at=NOW)
    assert jira["summary"].startswith("praman snapshot diff r")
    snow = build_payload("servicenow", run_label="r", records=records, generated_at=NOW)
    assert snow["category"] == "security"
    assert len(payload_sha256(siem)) == 64
    assert payload_sha256(siem) == payload_sha256(dict(reversed(list(siem.items()))))


def _gate() -> PolicyGate:
    return PolicyGate.from_path(POLICY_PATH, global_passive_only=True)


async def _send(url: str, handler: httpx.MockTransport, sink: Sink, kind: str = "siem"):  # type: ignore[no-untyped-def]
    records = diff_snapshots(BEFORE, AFTER)
    payloads = {kind: build_payload(kind, run_label="r", records=records, generated_at=NOW)}
    async with httpx.AsyncClient(transport=handler) as http:
        return await dispatch(
            [WebhookTarget(kind, url)],
            payloads,
            http=http,
            gate=_gate(),
            audit=sink,
            lab_hosts=["sim-webhook"],
            actor="test",
            role="system",
        )


async def test_webhook_reaches_the_lab_sink_over_http_and_is_audited() -> None:
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(202)

    sink = Sink()
    results = await _send("http://sim-webhook:9000/siem", httpx.MockTransport(handler), sink)
    assert [(r.status, r.http_status) for r in results] == [("SENT", 202)]
    assert seen[0]["total_changes"] == 4
    assert [e.action for e in sink.events] == ["policy.webhook.allow"]


@pytest.mark.parametrize(
    "url",
    [
        "http://siem.example.com/hook",  # plain HTTP to a non-lab host
        "https://app.au.bank.in/hook",  # the bank scope is never a target
        "https://user:pw@siem.example.com/hook",  # credentials in the URL
        "https://siem.example.com:8443/hook",  # non-standard port
    ],
)
async def test_webhook_gate_refuses_unsafe_targets_and_sends_nothing(url: str) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    sink = Sink()
    results = await _send(url, httpx.MockTransport(handler), sink)
    assert results[0].status == "SKIPPED"
    assert calls == []
    assert sink.events[0].action == "policy.webhook.deny"


async def test_webhook_failures_are_recorded_not_raised() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    results = await _send("https://siem.example.com/hook", httpx.MockTransport(boom), Sink())
    assert (results[0].status, results[0].detail) == ("FAILED", "ConnectError")
    bad = await _send(
        "https://siem.example.com/hook",
        httpx.MockTransport(lambda r: httpx.Response(500)),
        Sink(),
    )
    assert (bad[0].status, bad[0].http_status) == ("FAILED", 500)


def test_gate_check_webhook_codes() -> None:
    gate = _gate()
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_webhook("https://elsewhere.example.com/x", allowed_hosts=["siem.example.com"])
    assert exc.value.code is ViolationCode.WEBHOOK_NOT_ALLOWED
    decision = gate.check_webhook("https://siem.example.com/x", allowed_hosts=["siem.example.com"])
    assert decision.passive_enforced
    assert ChangeType.ADDED.value == "ADDED"


def test_a_failed_step_never_turns_its_entities_into_phantom_removals() -> None:
    from snapshots.diff import unreliable_entities

    # The vulnerability scan failed, so the current run has no findings at all.
    previous = _snapshot(
        finding={"app|CVE-1": {"tier": "Act"}, "app|CVE-2": {"tier": "Track"}},
        asset={"a.example": {"environment": "Prod"}},
    )
    current = _snapshot(finding={}, asset={"a.example": {"environment": "Prod"}})
    naive = diff_snapshots(previous, current)
    assert [r.change_type for r in naive] == [ChangeType.REMOVED, ChangeType.REMOVED]
    skip = unreliable_entities(["scan"])
    assert skip == {EntityType.FINDING}
    assert diff_snapshots(previous, current, skip=skip) == []
    # a step that does not own an entity type leaves it in the diff
    assert unreliable_entities(["collect"]) == {
        EntityType.LEAD,
        EntityType.VENDOR_ADVISORY,
        EntityType.THIRD_PARTY,
    }
    assert unreliable_entities(["unknown-step"]) == frozenset()
