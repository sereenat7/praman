"""Dual-mode readers for the two T3.1 runtime feeds added in Phase 3.

* ``HOST_INVENTORY_SOURCE``: Mode A ``sim_osquery://sim/data/osquery_results.log``,
  Mode B ``osquery_log:///<absolute path to osqueryd.results.log>``.
* ``RUNTIME_SERVICE_MAP_SOURCE``: Mode A
  ``sim_coroot://sim/data/coroot_applications.json``, Mode B
  ``coroot://<host>/<api path returning applications>``.

Both modes return the same shapes, so downstream code does not know which mode it is in:
osquery filesystem-logger result rows, and Coroot applications (``name``, ``types``).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx

from adapters.base import AdapterError, AdapterErrorCode
from intel.tools import parse_json_lines


def _split(uri: str) -> tuple[str, str, str, str]:
    """``scheme://netloc/path?query``. ``urlsplit`` rejects ``_`` in schemes (``sim_osquery``)."""
    scheme, sep, rest = uri.partition("://")
    if not sep:
        return "", "", uri, ""
    rest, _, query = rest.partition("?")
    netloc, slash, path = rest.partition("/")
    return scheme.lower(), netloc, slash + path, query


def _sim_path(sim_root: Path, raw: str) -> Path:
    path = (sim_root / raw).resolve()
    allowed = (sim_root / "sim").resolve()
    if allowed not in path.parents and path != allowed:
        raise AdapterError(
            AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT, f"{raw} is outside {allowed}", adapter="runtime"
        )
    if not path.is_file():
        raise AdapterError(AdapterErrorCode.NOT_FOUND, f"{path} not found", adapter="runtime")
    return path


def read_osquery_results(uri: str, *, sim_root: Path) -> list[dict[str, Any]]:
    scheme, netloc, upath, _query = _split(uri)
    if scheme == "sim_osquery":
        path = _sim_path(sim_root, f"{netloc}{upath}")
    elif scheme == "osquery_log":
        if netloc or not upath.startswith("/"):
            raise AdapterError(
                AdapterErrorCode.INVALID_SOURCE_URI,
                "expected osquery_log:///<absolute path to osqueryd.results.log>",
                adapter="osquery",
            )
        path = Path(upath)
        if not path.is_file():
            raise AdapterError(AdapterErrorCode.NOT_FOUND, f"{path} not found", adapter="osquery")
    else:
        raise AdapterError(
            AdapterErrorCode.UNSUPPORTED_SOURCE,
            f"unsupported host inventory {uri!r}",
            adapter="osquery",
        )
    rows = parse_json_lines(path.read_bytes(), tool="osquery")
    return [r for r in rows if isinstance(r, dict)]


async def read_coroot_applications(
    uri: str, *, sim_root: Path, http: httpx.AsyncClient, api_key: str | None
) -> list[Mapping[str, Any]]:
    scheme, netloc, upath, query = _split(uri)
    if scheme == "sim_coroot":
        path = _sim_path(sim_root, f"{netloc}{upath}")
        payload: Any = json.loads(path.read_text(encoding="utf-8"))
    elif scheme == "coroot":
        url = f"https://{netloc}{upath}" + (f"?{query}" if query else "")
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        try:
            response = await http.get(url, headers=headers, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise AdapterError(AdapterErrorCode.UNAVAILABLE, str(exc), adapter="coroot") from exc
        if response.status_code in {401, 403}:
            raise AdapterError(
                AdapterErrorCode.UNAUTHORIZED, "coroot rejected credentials", adapter="coroot"
            )
        if response.status_code != 200:
            raise AdapterError(
                AdapterErrorCode.UPSTREAM_ERROR,
                f"coroot answered {response.status_code}",
                adapter="coroot",
            )
        payload = response.json()
    else:
        raise AdapterError(
            AdapterErrorCode.UNSUPPORTED_SOURCE,
            f"unsupported service map {uri!r}",
            adapter="coroot",
        )
    apps = payload.get("applications") if isinstance(payload, Mapping) else payload
    if not isinstance(apps, list):
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, "no applications list", adapter="coroot"
        )
    return [a for a in apps if isinstance(a, Mapping)]
