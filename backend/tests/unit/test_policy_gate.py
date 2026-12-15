"""TARGET_POLICY gate: au.bank.in must stay passive; labbank.local may run active tooling."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.config import REPO_ROOT
from workers.policy_gate import (
    BbotInvocation,
    PolicyAuditEvent,
    PolicyDecision,
    PolicyGate,
    PolicyViolationError,
    Tool,
    UrlscanOperation,
    ViolationCode,
    load_target_policy,
    parse_bbot_argv,
)

POLICY_PATH = REPO_ROOT / "infra" / "target_policy.yml"

PASSIVE_BBOT = BbotInvocation(
    targets=("au.bank.in",),
    presets=("subdomain-enum",),
    require_flags=("passive",),
)


class RecordingAuditSink:
    def __init__(self) -> None:
        self.events: list[PolicyAuditEvent] = []

    async def record(self, event: PolicyAuditEvent) -> None:
        self.events.append(event)


@pytest.fixture
def gate() -> PolicyGate:
    """Gate as deployed for the Mode A lab: per-scope policy, global switch off."""
    return PolicyGate.from_path(POLICY_PATH, global_passive_only=False)


@pytest.fixture
def locked_gate() -> PolicyGate:
    """Gate with PASSIVE_ONLY=true kill-switch engaged."""
    return PolicyGate.from_path(POLICY_PATH, global_passive_only=True)


def _violation(exc_info: pytest.ExceptionInfo[PolicyViolationError]) -> ViolationCode:
    return exc_info.value.code


# ----------------------------------------------------------------------------- policy file


def test_policy_file_loads_and_hash_is_stable() -> None:
    first = load_target_policy(POLICY_PATH)
    second = load_target_policy(POLICY_PATH)
    assert first.policy_hash == second.policy_hash
    assert len(first.policy_hash) == 64
    names = {s.name for s in first.policy.scopes}
    assert names == {"au-bank-production", "labbank-simulation"}


def test_au_bank_scope_is_passive_and_has_no_nuclei() -> None:
    loaded = load_target_policy(POLICY_PATH)
    scope = next(s for s in loaded.policy.scopes if "au.bank.in" in s.domains)
    assert scope.passive_only is True
    assert Tool.NUCLEI not in scope.allowed_tools


# ----------------------------------------------------------------------------- BBOT positive


def test_passive_bbot_on_au_bank_is_allowed(gate: PolicyGate) -> None:
    decision = gate.check_bbot(PASSIVE_BBOT)
    assert decision.passive_enforced is True
    assert decision.scopes == ("au-bank-production",)
    argv = list(decision.argv)
    assert argv[argv.index("-rf") + 1] == "passive"
    assert "--no-deps" in argv
    assert "--allow-deadly" not in argv


@pytest.mark.parametrize(
    "target",
    [
        "au.bank.in",
        "netbanking.au.bank.in",
        "*.au.bank.in",
        "https://www.au.bank.in/login",
        "AU.BANK.IN.",
    ],
)
def test_au_bank_target_forms_resolve_to_passive_scope(gate: PolicyGate, target: str) -> None:
    assert gate.resolve_scope(target, tool=Tool.BBOT).name == "au-bank-production"


def test_allowlisted_passive_modules_are_allowed(gate: PolicyGate) -> None:
    inv = BbotInvocation(
        targets=("au.bank.in",),
        modules=("crt", "certspotter", "wayback", "urlscan", "dnsbimi", "dnstlsrpt", "asn"),
        require_flags=("passive",),
    )
    assert gate.check_bbot(inv).passive_enforced is True


def test_raw_passive_argv_is_allowed(gate: PolicyGate) -> None:
    argv = [
        "bbot", "-t", "au.bank.in", "-p", "subdomain-enum", "-rf", "passive",
        "--no-deps", "-om", "json", "-y", "--silent",
    ]  # fmt: skip
    decision = gate.check_bbot_argv(argv)
    assert decision.passive_enforced is True


def test_argv_round_trip_is_stable() -> None:
    argv = PASSIVE_BBOT.to_argv()
    assert parse_bbot_argv(argv).to_argv() == argv


# ----------------------------------------------------------------------------- BBOT negative


def test_missing_require_passive_flag_is_blocked(gate: PolicyGate) -> None:
    inv = BbotInvocation(targets=("au.bank.in",), presets=("subdomain-enum",), require_flags=())
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.MISSING_REQUIRED_FLAG


@pytest.mark.parametrize(
    "module",
    [
        "nuclei",
        "httpx",
        "portscan",
        "ffuf",
        "paramminer_headers",
        "paramminer_getparams",
        "sslcert",
        "wafw00f",
        "dnsbrute",
        "gowitness",
    ],
)
def test_active_modules_are_blocked_on_au_bank(gate: PolicyGate, module: str) -> None:
    inv = BbotInvocation(targets=("au.bank.in",), modules=(module,), require_flags=("passive",))
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.ACTIVE_MODULE


def test_unlisted_module_is_blocked_deny_by_default(gate: PolicyGate) -> None:
    inv = BbotInvocation(
        targets=("au.bank.in",), modules=("brand_new_module",), require_flags=("passive",)
    )
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.ACTIVE_MODULE


@pytest.mark.parametrize("flag", ["active", "aggressive", "loud", "deadly", "web-thorough"])
def test_active_flags_are_blocked_on_au_bank(gate: PolicyGate, flag: str) -> None:
    inv = BbotInvocation(targets=("au.bank.in",), flags=(flag,), require_flags=("passive",))
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.ACTIVE_FLAG


@pytest.mark.parametrize(
    "preset", ["spider", "web-thorough", "nuclei", "paramminer", "kitchen-sink"]
)
def test_active_presets_are_blocked_on_au_bank(gate: PolicyGate, preset: str) -> None:
    inv = BbotInvocation(targets=("au.bank.in",), presets=(preset,), require_flags=("passive",))
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.PRESET_NOT_ALLOWED


@pytest.mark.parametrize(
    "key",
    ["web.spider_distance", "web.spider_depth", "modules.nuclei.mode", "scope.report_distance"],
)
def test_spider_and_scope_config_overrides_are_blocked(gate: PolicyGate, key: str) -> None:
    inv = BbotInvocation(targets=("au.bank.in",), config=((key, "2"),), require_flags=("passive",))
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.CONFIG_NOT_ALLOWED


def test_config_file_is_blocked_on_passive_target(gate: PolicyGate) -> None:
    argv = ["bbot", "-t", "au.bank.in", "-rf", "passive", "-c", "evil-overrides.yml"]
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot_argv(argv)
    assert _violation(exc) is ViolationCode.CONFIG_NOT_ALLOWED


def test_allow_deadly_is_blocked_on_au_bank(gate: PolicyGate) -> None:
    argv = ["bbot", "-t", "au.bank.in", "-rf", "passive", "--allow-deadly"]
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot_argv(argv)
    assert _violation(exc) is ViolationCode.DEADLY_MODULES


@pytest.mark.parametrize(
    "argv",
    [
        ["bbot", "-t", "au.bank.in", "-rf", "passive", "-m", "crt,nuclei"],
        ["bbot", "-t", "au.bank.in", "-rf", "passive", "--modules=httpx"],
        ["bbot", "-t", "au.bank.in", "-rf", "passive", "-f", "subdomain-enum", "active"],
        ["bbot", "-t", "au.bank.in", "-p", "spider", "-rf", "passive"],
        ["bbot", "-t", "au.bank.in", "-rf", "safe"],
        ["bbot", "-t", "au.bank.in", "-rf", "passive", "-c", "web.spider_distance=2"],
    ],
)
def test_raw_argv_active_variants_are_blocked(gate: PolicyGate, argv: list[str]) -> None:
    with pytest.raises(PolicyViolationError):
        gate.check_bbot_argv(argv)


def test_unknown_cli_option_is_blocked(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot_argv(["bbot", "-t", "au.bank.in", "-rf", "passive", "--some-new-flag"])
    assert _violation(exc) is ViolationCode.UNKNOWN_OPTION


def test_mixed_targets_apply_strictest_rules(gate: PolicyGate) -> None:
    """A lab target cannot smuggle active modules onto au.bank.in in the same run."""
    inv = BbotInvocation(
        targets=("labbank.local", "au.bank.in"), modules=("httpx",), require_flags=("passive",)
    )
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.ACTIVE_MODULE


def test_whitelist_outside_policy_is_blocked(gate: PolicyGate) -> None:
    inv = BbotInvocation(
        targets=("au.bank.in",), whitelist=("example.com",), require_flags=("passive",)
    )
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.OUT_OF_SCOPE


# ----------------------------------------------------------------------------- scope


@pytest.mark.parametrize(
    "target",
    [
        "example.com",
        "au.bank.in.attacker.com",
        "evilau.bank.in",
        "bank.in",
        "8.8.8.8",
        "10.0.0.0/8",
    ],
)
def test_out_of_scope_targets_are_denied(gate: PolicyGate, target: str) -> None:
    inv = BbotInvocation(targets=(target,), require_flags=("passive",))
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.OUT_OF_SCOPE


@pytest.mark.parametrize("target", ["", "not a host!", "-dash.au.bank.in"])
def test_malformed_targets_are_rejected(gate: PolicyGate, target: str) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.resolve_scope(target, tool=Tool.BBOT)
    assert _violation(exc) is ViolationCode.INVALID_TARGET


def test_empty_target_list_is_rejected(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_bbot(BbotInvocation(targets=()))
    assert _violation(exc) is ViolationCode.INVALID_TARGET


# ----------------------------------------------------------------------------- labbank.local


def test_active_bbot_on_labbank_is_allowed(gate: PolicyGate) -> None:
    inv = BbotInvocation(
        targets=("api.labbank.local",),
        modules=("httpx", "portscan", "nuclei"),
        flags=("active",),
        presets=("spider",),
        require_flags=(),
        config=(("web.spider_distance", "2"),),
    )
    decision = gate.check_bbot(inv)
    assert decision.passive_enforced is False
    assert decision.scopes == ("labbank-simulation",)


def test_lab_cidr_target_is_in_lab_scope(gate: PolicyGate) -> None:
    assert gate.resolve_scope("172.29.10.5", tool=Tool.NUCLEI).name == "labbank-simulation"
    assert gate.resolve_scope("172.29.10.0/24", tool=Tool.NUCLEI).name == "labbank-simulation"


def test_lab_active_bbot_blocked_when_global_passive_only(locked_gate: PolicyGate) -> None:
    inv = BbotInvocation(targets=("labbank.local",), modules=("httpx",), require_flags=())
    with pytest.raises(PolicyViolationError) as exc:
        locked_gate.check_bbot(inv)
    assert _violation(exc) is ViolationCode.MISSING_REQUIRED_FLAG


# ----------------------------------------------------------------------------- Nuclei


def test_nuclei_on_au_bank_is_blocked(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_nuclei(["https://netbanking.au.bank.in"])
    assert _violation(exc) is ViolationCode.PASSIVE_ONLY_TARGET


def test_nuclei_on_labbank_is_allowed(gate: PolicyGate) -> None:
    decision = gate.check_nuclei(["http://api.labbank.local:8080", "172.29.0.20"])
    assert decision.tool is Tool.NUCLEI
    assert decision.scopes == ("labbank-simulation",)


def test_nuclei_mixed_lab_and_bank_is_blocked(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_nuclei(["labbank.local", "au.bank.in"])
    assert _violation(exc) is ViolationCode.PASSIVE_ONLY_TARGET


def test_nuclei_blocked_everywhere_when_global_passive_only(locked_gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        locked_gate.check_nuclei(["labbank.local"])
    assert _violation(exc) is ViolationCode.GLOBAL_PASSIVE_ONLY


def test_nuclei_out_of_scope_is_blocked(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_nuclei(["scanme.example.org"])
    assert _violation(exc) is ViolationCode.OUT_OF_SCOPE


def test_nuclei_requires_authorized_window(tmp_path: Path) -> None:
    now = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    policy_text = POLICY_PATH.read_text(encoding="utf-8").replace(
        "    always_authorized: true\n    authorized_windows: []",
        "    always_authorized: false\n"
        "    authorized_windows:\n"
        f"      - start: '{(now - timedelta(hours=1)).isoformat()}'\n"
        f"        end: '{(now + timedelta(hours=1)).isoformat()}'",
    )
    path = tmp_path / "policy.yml"
    path.write_text(policy_text, encoding="utf-8")
    windowed = PolicyGate.from_path(path, global_passive_only=False)

    assert windowed.check_nuclei(["labbank.local"], at=now).tool is Tool.NUCLEI
    with pytest.raises(PolicyViolationError) as exc:
        windowed.check_nuclei(["labbank.local"], at=now + timedelta(hours=2))
    assert _violation(exc) is ViolationCode.OUTSIDE_AUTHORIZED_WINDOW


def test_nuclei_rejects_naive_timestamp(gate: PolicyGate) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        gate.check_nuclei(["labbank.local"], at=datetime(2026, 1, 1))


# ----------------------------------------------------------------------------- URLScan.io


def test_urlscan_search_allowed_on_au_bank(gate: PolicyGate) -> None:
    decision = gate.check_urlscan(["au.bank.in"], operation=UrlscanOperation.SEARCH)
    assert decision.passive_enforced is True


def test_urlscan_submit_blocked_on_au_bank(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_urlscan(["www.au.bank.in"], operation=UrlscanOperation.SUBMIT)
    assert _violation(exc) is ViolationCode.PASSIVE_ONLY_TARGET


def test_urlscan_not_allowed_on_lab_scope(gate: PolicyGate) -> None:
    with pytest.raises(PolicyViolationError) as exc:
        gate.check_urlscan(["labbank.local"], operation=UrlscanOperation.SEARCH)
    assert _violation(exc) is ViolationCode.TOOL_NOT_ALLOWED


# ----------------------------------------------------------------------------- audit trail


async def test_denied_bbot_is_audited_and_reraised(gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    inv = BbotInvocation(targets=("au.bank.in",), modules=("nuclei",), require_flags=("passive",))
    with pytest.raises(PolicyViolationError):
        await gate.enforce_bbot(inv, actor="temporal-worker", role="system", audit=sink)
    assert len(sink.events) == 1
    event = sink.events[0]
    assert event.action == "policy.bbot.deny"
    assert event.policy_enforced is True
    assert event.resource == "au.bank.in"
    assert event.details["violation"] == "ACTIVE_MODULE"
    assert event.details["module"] == "nuclei"
    assert event.details["policy_hash"] == gate.policy_hash


async def test_allowed_bbot_is_audited(gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    decision = await gate.enforce_bbot(
        PASSIVE_BBOT, actor="analyst@bank", role="analyst", audit=sink
    )
    assert isinstance(decision, PolicyDecision)
    assert [e.action for e in sink.events] == ["policy.bbot.allow"]
    assert sink.events[0].details["passive_enforced"] is True


async def test_denied_nuclei_is_audited(gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    with pytest.raises(PolicyViolationError):
        await gate.enforce_nuclei(["au.bank.in"], actor="admin@bank", role="admin", audit=sink)
    assert sink.events[0].action == "policy.nuclei.deny"
    assert sink.events[0].details["violation"] == "PASSIVE_ONLY_TARGET"


async def test_urlscan_submit_denial_is_audited(gate: PolicyGate) -> None:
    sink = RecordingAuditSink()
    with pytest.raises(PolicyViolationError):
        await gate.enforce_urlscan(
            ["au.bank.in"],
            operation=UrlscanOperation.SUBMIT,
            actor="temporal-worker",
            role="system",
            audit=sink,
        )
    assert sink.events[0].details["operation"] == "submit"
