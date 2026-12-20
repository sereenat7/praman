"""Dependency-Track SPDX license policies, managed as versioned configuration (Workstream C).

``infra/dtrack/license_policies.yml`` lists policies, each a set of SPDX license
ids and a violation state (``FAIL`` / ``WARN`` / ``INFO``). Which licenses are
denied or need review is a **[BANK]** decision (legal / OSPO); the shipped file is
a starting point.

Each policy is realised in Dependency-Track as:

* a license group named ``praman:<policy name>`` holding exactly the listed licenses;
* a policy with the same name, operator ``ANY``, the configured violation state,
  and one condition ``LICENSE_GROUP IS <group>``.

:func:`plan` computes the changes from the current Dependency-Track state
(pure, testable); :func:`apply` performs them. Running ``apply`` twice changes
nothing the second time.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from vuln.dtrack import DependencyTrackClient

GROUP_PREFIX = "praman:"
_SPDX_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$")


class LicensePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=3, max_length=200)
    violation_state: Literal["FAIL", "WARN", "INFO"]
    description: str = ""
    licenses: tuple[str, ...] = Field(min_length=1)

    @field_validator("licenses")
    @classmethod
    def _spdx(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for lic in value:
            if not _SPDX_ID.match(lic):
                raise ValueError(f"not an SPDX license id: {lic!r}")
        if len(set(value)) != len(value):
            raise ValueError("duplicate license ids")
        return tuple(sorted(value))

    @property
    def group_name(self) -> str:
        return f"{GROUP_PREFIX}{self.name}"


class LicensePolicyFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    policies: tuple[LicensePolicy, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> LicensePolicyFile:
        names = [p.name for p in self.policies]
        if len(set(names)) != len(names):
            raise ValueError("policy names must be unique")
        return self


def load(path: Path) -> tuple[LicensePolicyFile, str]:
    """The parsed file and its SHA-256 (recorded with every sync)."""
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    return LicensePolicyFile.model_validate(data), hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Action:
    kind: Literal[
        "create_group",
        "add_license",
        "remove_license",
        "create_policy",
        "set_state",
        "add_condition",
        "unknown_license",
    ]
    target: str
    detail: str = ""


def _by_name(items: Sequence[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    return {str(i.get("name")): i for i in items if i.get("name")}


def plan(
    desired: LicensePolicyFile,
    groups: Sequence[Mapping[str, Any]],
    policies: Sequence[Mapping[str, Any]],
    known_licenses: frozenset[str],
) -> list[Action]:
    """Changes needed to make Dependency-Track match ``desired``.

    ``known_licenses`` are the SPDX ids Dependency-Track's license database contains;
    others cannot be added to a group and are reported as ``unknown_license``.
    """
    actions: list[Action] = []
    existing_groups = _by_name(groups)
    existing_policies = _by_name(policies)
    for policy in desired.policies:
        group = existing_groups.get(policy.group_name)
        current = {str(m.get("licenseId")) for m in (group or {}).get("licenses") or []}
        if group is None:
            actions.append(Action("create_group", policy.group_name))
        for lic in policy.licenses:
            if lic not in known_licenses:
                actions.append(Action("unknown_license", policy.group_name, lic))
            elif lic not in current:
                actions.append(Action("add_license", policy.group_name, lic))
        for lic in sorted(current - set(policy.licenses)):
            actions.append(Action("remove_license", policy.group_name, lic))
        existing = existing_policies.get(policy.name)
        if existing is None:
            actions.append(Action("create_policy", policy.name, policy.violation_state))
            actions.append(Action("add_condition", policy.name, policy.group_name))
            continue
        if str(existing.get("violationState")) != policy.violation_state:
            actions.append(Action("set_state", policy.name, policy.violation_state))
        group_uuid = str((group or {}).get("uuid", ""))
        has_condition = any(
            c.get("subject") == "LICENSE_GROUP"
            and c.get("operator") == "IS"
            and (group is not None and str(c.get("value")) == group_uuid)
            for c in existing.get("policyConditions") or []
        )
        if not has_condition:
            actions.append(Action("add_condition", policy.name, policy.group_name))
    return actions


async def apply(client: DependencyTrackClient, desired: LicensePolicyFile) -> list[Action]:
    """Bring Dependency-Track in line with ``desired``; returns the actions performed."""
    groups = await client.license_groups()
    policies = await client.policies()
    wanted = sorted({lic for p in desired.policies for lic in p.licenses})
    uuids: dict[str, str] = {}
    for lic in wanted:
        uuid = await client.license_uuid(lic)
        if uuid:
            uuids[lic] = uuid
    # License uuids of members already in groups, for removals.
    for group in groups:
        for member in group.get("licenses") or []:
            if member.get("licenseId") and member.get("uuid"):
                uuids.setdefault(str(member["licenseId"]), str(member["uuid"]))
    actions = plan(desired, groups, policies, frozenset(uuids))
    group_by_name = {str(g["name"]): dict(g) for g in groups if g.get("name")}
    policy_by_name = {str(p["name"]): dict(p) for p in policies if p.get("name")}
    for action in actions:
        if action.kind == "create_group":
            group_by_name[action.target] = await client.create_license_group(action.target)
        elif action.kind == "add_license":
            await client.add_license_to_group(
                str(group_by_name[action.target]["uuid"]), uuids[action.detail]
            )
        elif action.kind == "remove_license":
            await client.remove_license_from_group(
                str(group_by_name[action.target]["uuid"]), uuids[action.detail]
            )
        elif action.kind == "create_policy":
            policy_by_name[action.target] = await client.create_policy(action.target, action.detail)
        elif action.kind == "set_state":
            updated = {**policy_by_name[action.target], "violationState": action.detail}
            await client.update_policy(updated)
        elif action.kind == "add_condition":
            await client.add_condition(
                str(policy_by_name[action.target]["uuid"]),
                subject="LICENSE_GROUP",
                value=str(group_by_name[action.detail]["uuid"]),
            )
    return actions
