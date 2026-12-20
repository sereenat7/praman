"""Load the BIA / dependency register (``BIA_SOURCE``): Mode A fixture or a bank HTTPS endpoint.

* ``sim_bia://sim/bia/bia.json``: a file under ``SIM_ROOT`` (Mode A).
* ``https://...``: a read-only GET of the bank's register export (Mode B). The host must be on
  ``INTEL_SOURCE_ALLOWLIST`` and the request passes the TARGET_POLICY gate.

Both modes return the same :class:`~risk.bia.Bia`; a missing or invalid register is an error,
never a silent default, so the caller can score with an explicit ``bia_missing`` flag instead.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from risk.bia import Bia, parse_bia
from workers.policy_gate import AuditSink, PolicyGate

SIM_PREFIX = "sim_bia://"


class BiaSourceError(Exception):
    """The BIA register could not be loaded or parsed."""


def _within(base: Path, relative: str) -> Path:
    root = base.resolve()
    path = (root / relative).resolve()
    if root != path and root not in path.parents:
        raise BiaSourceError("BIA fixture path escapes SIM_ROOT")
    return path


async def load_bia(
    source: str,
    *,
    sim_root: Path,
    http: httpx.AsyncClient,
    gate: PolicyGate,
    audit: AuditSink,
    allowed_hosts: Iterable[str],
    actor: str,
    role: str,
) -> Bia:
    try:
        if source.startswith(SIM_PREFIX):
            path = _within(sim_root, source.removeprefix(SIM_PREFIX))
            text = await asyncio.to_thread(path.read_text, "utf-8")
            return parse_bia(text)
        if urlsplit(source).scheme == "https":
            await gate.enforce_intel_feed(
                source, allowed_hosts=allowed_hosts, actor=actor, role=role, audit=audit
            )
            response = await http.get(source, follow_redirects=False)
            response.raise_for_status()
            return parse_bia(response.text)
    except (OSError, ValueError, httpx.HTTPError) as exc:
        raise BiaSourceError(
            f"cannot load BIA from {urlsplit(source).hostname or 'file'}: {exc}"
        ) from exc
    raise BiaSourceError("BIA_SOURCE must be sim_bia://<path> or an https:// URL")
