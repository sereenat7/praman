"""Lab-only ``http_fetch``: praman may request pages itself only on labbank.local."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.config import REPO_ROOT
from workers.policy_gate import (
    PolicyAuditEvent,
    PolicyConfigurationError,
    PolicyGate,
    PolicyViolationError,
    Tool,
    ViolationCode,
    load_target_policy,
)

POLICY_PATH = REPO_ROOT / "infra" / "target_policy.yml"
NOW = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)


class RecordingAuditSink:
    def __init__(self) -> None:
        self.events: list[PolicyAuditEvent] = []

    async def record(self, event: PolicyAuditEvent) -> None:
        self.events.append(event)


@pytest.fixture
def lab_gate() -> PolicyGate:
    """Lab worker: PASSIVE_ONLY=false so lab scopes may use active tools."""
    return PolicyGate.from_path(POLICY_PATH, global_passive_only=False)


@pytest.fixture
def locked_gate() -> PolicyGate:
    return PolicyGate.from_path(POLICY_PATH, global_passive_only=True)


@pytest.mark.parametrize(
    "target",
    [
        "http://payments.labbank.local/payments/v2/health",
        "netbanking.labbank.local",
        "172.29.0.10",
    ],
)
def test_http_fetch_allowed_on_lab(lab_gate: PolicyGate, target: str) -> None:
    decision = lab_gate.check_http_fetch([target], at=NOW)
    assert decision.tool is Tool.HTTP_FETCH
    assert decision.scopes == ("labbank-simulation",)
    assert decision.passive_enforced is False


@pytest.mark.parametrize(
    "target",
    ["https://au.bank.in/", "netbanking.au.bank.in", "https://www.au.bank.in/login?x=1"],
)
def test_http_fetch_blocked_on_au_bank(lab_gate: PolicyGate, target: str) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        lab_gate.check_http_fetch([target], at=NOW)
    assert exc.value.code is ViolationCode.PASSIVE_ONLY_TARGET
    assert exc.value.tool is Tool.HTTP_FETCH


def test_mixed_targets_blocked_if_any_is_passive(lab_gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        lab_gate.check_http_fetch(["payments.labbank.local", "au.bank.in"], at=NOW)
    assert exc.value.code is ViolationCode.PASSIVE_ONLY_TARGET


def test_http_fetch_out_of_scope(lab_gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        lab_gate.check_http_fetch(["https://example.com/"], at=NOW)
    assert exc.value.code is ViolationCode.OUT_OF_SCOPE


def test_global_passive_switch_blocks_lab_fetch(locked_gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        locked_gate.check_http_fetch(["payments.labbank.local"], at=NOW)
    assert exc.value.code is ViolationCode.GLOBAL_PASSIVE_ONLY


def test_empty_targets_rejected(lab_gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        lab_gate.check_http_fetch([], at=NOW)
    assert exc.value.code is ViolationCode.INVALID_TARGET


def test_naive_timestamp_rejected(lab_gate: PolicyGate) -> None:
    naive = datetime(2026, 12, 16)
    with pytest.raises(ValueError, match="timezone-aware"):
        lab_gate.check_http_fetch(["payments.labbank.local"], at=naive)


async def test_enforce_http_fetch_audits_allow_and_deny(lab_gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    await lab_gate.enforce_http_fetch(
        ["payments.labbank.local"], actor="worker", role="system", audit=sink, at=NOW
    )
    with pytest.raises(PolicyViolationError):
        await lab_gate.enforce_http_fetch(
            ["au.bank.in"], actor="worker", role="system", audit=sink, at=NOW
        )
    assert [e.action for e in sink.events] == ["policy.http_fetch.allow", "policy.http_fetch.deny"]
    assert sink.events[1].details["violation"] == "PASSIVE_ONLY_TARGET"
    assert sink.events[0].details["policy_hash"] == lab_gate.policy_hash


def test_intel_feed_requires_allowlisted_https_host(lab_gate: PolicyGate) -> None:
    decision = lab_gate.check_intel_feed(
        "https://api.ransomware.live/v2/recentvictims",
        allowed_hosts=("api.ransomware.live",),
    )
    assert decision.tool is Tool.INTEL_FEED
    assert decision.passive_enforced

    for url in (
        "http://api.ransomware.live/v2/recentvictims",
        "https://au.bank.in/",
        "https://not-allowlisted.example/",
    ):
        with pytest.raises(PolicyViolationError) as exc:
            lab_gate.check_intel_feed(url, allowed_hosts=("api.ransomware.live",))
        assert exc.value.code is ViolationCode.INTEL_SOURCE_NOT_ALLOWED


async def test_intel_feed_policy_audits_allow_and_deny(lab_gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    await lab_gate.enforce_intel_feed(
        "https://api.ransomware.live/v2/recentvictims",
        allowed_hosts=("api.ransomware.live",),
        actor="worker",
        role="system",
        audit=sink,
    )
    with pytest.raises(PolicyViolationError):
        await lab_gate.enforce_intel_feed(
            "https://au.bank.in/",
            allowed_hosts=("au.bank.in",),
            actor="worker",
            role="system",
            audit=sink,
        )
    assert [event.action for event in sink.events] == [
        "policy.intel_feed.allow",
        "policy.intel_feed.deny",
    ]


def _write(tmp_path: Path, data: dict[str, Any]) -> Path:
    path = tmp_path / "policy.yml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_policy_cannot_allow_http_fetch_on_au_bank(tmp_path: Path) -> None:
    data: dict[str, Any] = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    data["scopes"][0]["allowed_tools"].append("http_fetch")
    with pytest.raises(PolicyConfigurationError, match="http_fetch"):
        load_target_policy(_write(tmp_path, data))


def test_au_bank_scope_has_no_active_tools() -> None:
    policy = load_target_policy(POLICY_PATH).policy
    au = next(s for s in policy.scopes if "au.bank.in" in s.domains)
    assert set(au.allowed_tools) == {Tool.BBOT, Tool.URLSCAN}
