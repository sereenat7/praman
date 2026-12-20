"""Structural diff between two scan snapshots (PRD T5.2, AC-5).

Pure: it compares two :class:`Snapshot` values and returns :class:`DiffRecord` rows. Entities
are keyed by human-readable names (FQDNs, API paths, dedup keys, vendor names); internal ids
never appear. Output order is fixed so identical inputs give identical diffs.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any


class EntityType(StrEnum):
    ASSET = "asset"
    API = "api"
    TECHNOLOGY = "technology"
    FINDING = "finding"
    THIRD_PARTY = "third_party"
    LEAD = "lead"
    VENDOR_ADVISORY = "vendor_advisory"


class ChangeType(StrEnum):
    ADDED = "ADDED"
    REMOVED = "REMOVED"
    MODIFIED = "MODIFIED"


@dataclass(frozen=True)
class Snapshot:
    """``entities[type][key]`` is the comparable attributes of one entity in one run."""

    entities: Mapping[EntityType, Mapping[str, Mapping[str, Any]]] = field(default_factory=dict)


@dataclass(frozen=True)
class DiffRecord:
    entity_type: EntityType
    change_type: ChangeType
    entity: str
    summary: dict[str, Any]


_RISK_FIELD = "expected_risk"

ENTITIES_BY_FAILED_STEP: dict[str, frozenset[EntityType]] = {
    "collect_captures": frozenset({EntityType.FINDING, EntityType.TECHNOLOGY}),
    "map_assets": frozenset({EntityType.ASSET}),
    "fingerprint_tech": frozenset({EntityType.TECHNOLOGY}),
    "inventory_apis": frozenset({EntityType.API}),
    "scan": frozenset({EntityType.FINDING}),
    "score": frozenset({EntityType.FINDING}),
    "collect": frozenset({EntityType.LEAD, EntityType.VENDOR_ADVISORY, EntityType.THIRD_PARTY}),
}
"""Entity types a failed workflow step cannot vouch for.

A step that failed produced no data, so comparing its entities would report everything as
REMOVED. Those types are left out of the diff instead (their previous state stands)."""


def unreliable_entities(failed_steps: Iterable[str]) -> frozenset[EntityType]:
    return frozenset().union(*(ENTITIES_BY_FAILED_STEP.get(s, frozenset()) for s in failed_steps))


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, (list, tuple, set, frozenset)):
        return (
            sorted(_plain(v) for v in value)
            if isinstance(value, (set, frozenset))
            else [_plain(v) for v in value]
        )
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    return value


def _differs(name: str, before: Any, after: Any, raw_r_change: Decimal) -> bool:
    if name == _RISK_FIELD:
        try:
            return abs(Decimal(str(after)) - Decimal(str(before))) >= raw_r_change
        except InvalidOperation:
            return bool(before != after)
    return bool(_plain(before) != _plain(after))


def diff_snapshots(
    previous: Snapshot | None,
    current: Snapshot,
    *,
    raw_r_change: Decimal = Decimal(1),
    skip: frozenset[EntityType] = frozenset(),
) -> list[DiffRecord]:
    """ADDED / REMOVED / MODIFIED entities. With no previous snapshot there is no baseline."""
    if previous is None:
        return []
    records: list[DiffRecord] = []
    for entity_type in EntityType:
        if entity_type in skip:
            continue
        before = previous.entities.get(entity_type, {})
        after = current.entities.get(entity_type, {})
        for key in sorted(after.keys() - before.keys()):
            records.append(
                DiffRecord(
                    entity_type,
                    ChangeType.ADDED,
                    key,
                    {"entity": key, "after": _plain(after[key])},
                )
            )
        for key in sorted(before.keys() - after.keys()):
            records.append(
                DiffRecord(
                    entity_type,
                    ChangeType.REMOVED,
                    key,
                    {"entity": key, "before": _plain(before[key])},
                )
            )
        for key in sorted(before.keys() & after.keys()):
            fields = sorted(
                name
                for name in before[key].keys() | after[key].keys()
                if _differs(name, before[key].get(name), after[key].get(name), raw_r_change)
            )
            if fields:
                records.append(
                    DiffRecord(
                        entity_type,
                        ChangeType.MODIFIED,
                        key,
                        {
                            "entity": key,
                            "changed_fields": fields,
                            "before": {f: _plain(before[key].get(f)) for f in fields},
                            "after": {f: _plain(after[key].get(f)) for f in fields},
                        },
                    )
                )
    return records


def count_by_type(records: list[DiffRecord]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for record in records:
        bucket = counts.setdefault(record.entity_type.value, {c.value: 0 for c in ChangeType})
        bucket[record.change_type.value] += 1
    return counts
