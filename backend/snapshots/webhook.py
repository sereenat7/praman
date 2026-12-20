"""SIEM / Jira / ServiceNow webhook payloads and gated dispatch (PRD T5.2, AC-5).

Payloads carry human-readable names only. Every request passes the TARGET_POLICY gate first
(HTTPS to a configured host, the lab sink over HTTP, never the bank domain) and every attempt
is recorded with the payload's SHA-256, not the payload.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from snapshots.diff import DiffRecord, count_by_type
from workers.policy_gate import AuditSink, PolicyGate, PolicyViolationError

MAX_CHANGES = 100
"""Changes listed in a payload; the counts always cover every change."""


@dataclass(frozen=True)
class WebhookTarget:
    kind: str
    """``siem``, ``jira`` or ``servicenow``."""
    url: str


@dataclass(frozen=True)
class DeliveryResult:
    kind: str
    target_host: str
    payload_sha256: str
    status: str
    """``SENT``, ``FAILED`` or ``SKIPPED``."""
    http_status: int | None = None
    detail: str | None = None


def _changes(records: Sequence[DiffRecord]) -> list[dict[str, Any]]:
    return [
        {
            "entity_type": r.entity_type.value,
            "change": r.change_type.value,
            "entity": r.entity,
            "detail": r.summary,
        }
        for r in records[:MAX_CHANGES]
    ]


def _headline(counts: dict[str, dict[str, int]]) -> str:
    parts = [
        f"{kind}: " + ", ".join(f"{n} {change.lower()}" for change, n in bucket.items() if n)
        for kind, bucket in sorted(counts.items())
        if any(bucket.values())
    ]
    return "; ".join(parts) or "no structural changes"


def build_payload(
    kind: str, *, run_label: str, records: Sequence[DiffRecord], generated_at: datetime
) -> dict[str, Any]:
    counts = count_by_type(list(records))
    headline = _headline(counts)
    if kind == "jira":
        return {
            "summary": f"praman snapshot diff {run_label}: {headline}",
            "description": json.dumps(_changes(records)[:20], sort_keys=True),
            "labels": ["praman", "attack-surface"],
        }
    if kind == "servicenow":
        return {
            "short_description": f"praman snapshot diff {run_label}: {headline}",
            "description": json.dumps(_changes(records)[:20], sort_keys=True),
            "category": "security",
        }
    return {
        "source": "praman",
        "event": "snapshot_diff",
        "run": run_label,
        "generated_at": generated_at.isoformat(),
        "counts": counts,
        "total_changes": len(records),
        "changes": _changes(records),
    }


def payload_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


async def dispatch(
    targets: Sequence[WebhookTarget],
    payloads: dict[str, dict[str, Any]],
    *,
    http: httpx.AsyncClient,
    gate: PolicyGate,
    audit: AuditSink,
    lab_hosts: Sequence[str],
    actor: str,
    role: str,
    timeout_seconds: float = 15.0,
    on_result: Callable[[DeliveryResult], None] | None = None,
) -> list[DeliveryResult]:
    """POST each payload to its target. Failures are recorded, never raised."""
    allowed = {h for t in targets if (h := (urlsplit(t.url).hostname or "").lower())}
    results: list[DeliveryResult] = []
    for target in sorted(targets, key=lambda t: t.kind):
        payload = payloads[target.kind]
        digest = payload_sha256(payload)
        host = (urlsplit(target.url).hostname or "<invalid>").lower()
        try:
            await gate.enforce_webhook(
                target.url,
                allowed_hosts=allowed,
                lab_hosts=lab_hosts,
                actor=actor,
                role=role,
                audit=audit,
            )
            response = await http.post(
                target.url, json=payload, timeout=timeout_seconds, follow_redirects=False
            )
            ok = 200 <= response.status_code < 300
            result = DeliveryResult(
                target.kind,
                host,
                digest,
                "SENT" if ok else "FAILED",
                response.status_code,
                None if ok else f"HTTP {response.status_code}",
            )
        except PolicyViolationError as exc:
            result = DeliveryResult(target.kind, host, digest, "SKIPPED", None, exc.message)
        except httpx.HTTPError as exc:
            result = DeliveryResult(target.kind, host, digest, "FAILED", None, type(exc).__name__)
        results.append(result)
        if on_result is not None:
            on_result(result)
    return results
