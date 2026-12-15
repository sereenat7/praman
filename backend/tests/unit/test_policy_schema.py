"""Policy file validation and hard invariants."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from app.config import REPO_ROOT
from workers.policy_gate import (
    PolicyConfigurationError,
    compute_policy_hash,
    load_target_policy,
    parse_target,
)

POLICY_PATH = REPO_ROOT / "infra" / "target_policy.yml"


def _base() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    return data


def _write(tmp_path: Path, data: dict[str, Any]) -> Path:
    path = tmp_path / "policy.yml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_au_bank_cannot_be_made_active(tmp_path: Path) -> None:
    data = _base()
    data["scopes"][0]["passive_only"] = False
    with pytest.raises(PolicyConfigurationError, match=r"passive-only in every mode"):
        load_target_policy(_write(tmp_path, data))


def test_parent_domain_scope_covering_au_bank_must_be_passive(tmp_path: Path) -> None:
    data = _base()
    data["scopes"].append(
        {
            "name": "bank-in-wide",
            "domains": ["bank.in"],
            "passive_only": False,
            "allowed_tools": ["bbot"],
        }
    )
    with pytest.raises(PolicyConfigurationError):
        load_target_policy(_write(tmp_path, data))


def test_nuclei_cannot_be_allowed_on_au_bank(tmp_path: Path) -> None:
    data = _base()
    data["scopes"][0]["allowed_tools"].append("nuclei")
    with pytest.raises(PolicyConfigurationError, match="nuclei"):
        load_target_policy(_write(tmp_path, data))


def test_default_action_must_be_deny(tmp_path: Path) -> None:
    data = _base()
    data["default_action"] = "allow"
    with pytest.raises(PolicyConfigurationError):
        load_target_policy(_write(tmp_path, data))


def test_module_cannot_be_both_allowed_and_denied(tmp_path: Path) -> None:
    data = _base()
    data["bbot"]["passive_module_allowlist"].append("nuclei")
    with pytest.raises(PolicyConfigurationError, match="both allow-listed and denied"):
        load_target_policy(_write(tmp_path, data))


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    data = _base()
    data["scopes"][0]["passive"] = True
    with pytest.raises(PolicyConfigurationError):
        load_target_policy(_write(tmp_path, data))


def test_duplicate_scope_names_rejected(tmp_path: Path) -> None:
    data = _base()
    data["scopes"][1]["name"] = data["scopes"][0]["name"]
    with pytest.raises(PolicyConfigurationError, match="unique"):
        load_target_policy(_write(tmp_path, data))


def test_naive_window_rejected(tmp_path: Path) -> None:
    data = _base()
    data["scopes"][1]["authorized_windows"] = [
        {"start": "2026-12-15T10:00:00", "end": "2026-12-15T11:00:00"}
    ]
    with pytest.raises(PolicyConfigurationError, match="timezone"):
        load_target_policy(_write(tmp_path, data))


def test_missing_and_malformed_files(tmp_path: Path) -> None:
    with pytest.raises(PolicyConfigurationError, match="not found"):
        load_target_policy(tmp_path / "absent.yml")
    bad = tmp_path / "bad.yml"
    bad.write_text("scopes: [unclosed", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError, match="YAML"):
        load_target_policy(bad)
    listy = tmp_path / "list.yml"
    listy.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(PolicyConfigurationError, match="mapping"):
        load_target_policy(listy)


def test_hash_changes_when_policy_changes(tmp_path: Path) -> None:
    original = load_target_policy(POLICY_PATH)
    data = _base()
    data["bbot"]["passive_module_allowlist"].remove("wayback")
    changed = load_target_policy(_write(tmp_path, data))
    assert original.policy_hash != changed.policy_hash
    assert compute_policy_hash(changed.policy) == changed.policy_hash


def test_hash_ignores_formatting(tmp_path: Path) -> None:
    reformatted = _write(tmp_path, _base())
    assert (
        load_target_policy(reformatted).policy_hash == load_target_policy(POLICY_PATH).policy_hash
    )


@pytest.mark.parametrize(
    ("raw", "host", "network"),
    [
        ("WWW.AU.BANK.IN.", "www.au.bank.in", None),
        ("https://api.au.bank.in:8443/v1", "api.au.bank.in", None),
        ("security@au.bank.in", "au.bank.in", None),
        ("au.bank.in:443", "au.bank.in", None),
        ("203.0.113.7", None, "203.0.113.7/32"),
        ("203.0.113.0/24", None, "203.0.113.0/24"),
        ("[2001:db8::1]", None, "2001:db8::1/128"),
        ("http://[2001:db8::1]:8080/", None, "2001:db8::1/128"),
    ],
)
def test_parse_target_forms(raw: str, host: str | None, network: str | None) -> None:
    parsed = parse_target(raw)
    assert parsed.host == host
    assert (str(parsed.network) if parsed.network else None) == network
