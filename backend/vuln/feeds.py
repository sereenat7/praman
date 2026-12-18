"""Dual-mode readers for the Phase 4 reference feeds.

``MALICIOUS_PACKAGES_SOURCE``
  * Mode A ``sim_osv://sim/vuln/malicious-packages/``: every OSV record in the directory.
  * Mode B ``osv_dir:///<absolute path>``: a bank-mirrored checkout of
    github.com/ossf/malicious-packages; only the directories of packages present
    in the SBOMs are read.
  * Mode B ``ossf_git://github.com/ossf/malicious-packages``: shallow clone (or
    fast-forward) into ``MALICIOUS_PACKAGES_CACHE_DIR``, then as ``osv_dir``.

``KEV_SOURCE``
  * Mode A ``sim_kev://sim/vuln/kev/``: ``cisa_kev.json`` + ``enisa_exploited.json``.
  * Mode B ``kev_feeds://public``: ``CISA_KEV_URL`` and the paginated ``ENISA_EXPLOITED_URL``.

Both modes return the same objects (:class:`MaliciousIndex`, :class:`KevCatalog`).
These are public reference datasets: no bank data is sent to fetch them.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Sequence
from pathlib import Path

import httpx

from adapters.base import AdapterError, AdapterErrorCode, CommandRunner
from adapters.http import get_json
from intel.runtime_sources import _split
from vuln import kev as kev_mod
from vuln import osv_malicious
from vuln.sbom import AssetComponent

ADAPTER = "reference-feeds"
OSSF_REPO = "https://github.com/ossf/malicious-packages.git"
ENISA_PAGE_SIZE = 100
ENISA_MAX_PAGES = 50


def _sim_dir(sim_root: Path, raw: str) -> Path:
    path = (sim_root / raw.lstrip("/")).resolve()
    allowed = (sim_root / "sim").resolve()
    if allowed not in path.parents and path != allowed:
        raise AdapterError(
            AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT, f"{raw} is outside {allowed}", adapter=ADAPTER
        )
    if not path.is_dir():
        raise AdapterError(AdapterErrorCode.NOT_FOUND, f"{path} not found", adapter=ADAPTER)
    return path


def _absolute_dir(upath: str, netloc: str, scheme: str) -> Path:
    if netloc or not upath.startswith("/"):
        raise AdapterError(
            AdapterErrorCode.INVALID_SOURCE_URI,
            f"expected {scheme}:///<absolute path>",
            adapter=ADAPTER,
        )
    path = Path(upath)
    if not path.is_dir():
        raise AdapterError(AdapterErrorCode.NOT_FOUND, f"{path} not found", adapter=ADAPTER)
    return path


async def _sync_ossf(cache_dir: Path, runner: CommandRunner, timeout_seconds: float) -> Path:
    checkout = cache_dir / "malicious-packages"
    env = {"GIT_TERMINAL_PROMPT": "0"}
    if (checkout / ".git").is_dir():
        argv = ["git", "-C", str(checkout), "pull", "--ff-only", "--depth", "1"]
    else:
        await asyncio.to_thread(cache_dir.mkdir, parents=True, exist_ok=True)
        argv = ["git", "clone", "--depth", "1", "--single-branch", OSSF_REPO, str(checkout)]
    result = await runner.run(argv, env=env, timeout_seconds=timeout_seconds)
    if result.returncode != 0:
        raise AdapterError(
            AdapterErrorCode.UNAVAILABLE,
            f"git {argv[1]} of ossf/malicious-packages failed: "
            f"{result.stderr.decode('utf-8', 'replace')[-400:]}",
            adapter=ADAPTER,
        )
    return checkout


async def malicious_index(
    uri: str,
    *,
    sim_root: Path,
    components: Sequence[AssetComponent],
    runner: CommandRunner,
    cache_dir: Path,
    timeout_seconds: float,
) -> osv_malicious.MaliciousIndex:
    scheme, netloc, upath, _ = _split(uri)
    if scheme == "sim_osv":
        return osv_malicious.load_directory(_sim_dir(sim_root, f"{netloc}{upath}"))
    if scheme == "osv_dir":
        root = _absolute_dir(upath, netloc, scheme)
        return osv_malicious.load_for_components(root, components)
    if scheme == "ossf_git":
        if f"{netloc}{upath}".rstrip("/") != "github.com/ossf/malicious-packages":
            raise AdapterError(
                AdapterErrorCode.INVALID_SOURCE_URI,
                "ossf_git:// only supports github.com/ossf/malicious-packages",
                adapter=ADAPTER,
            )
        root = await _sync_ossf(cache_dir, runner, timeout_seconds)
        return osv_malicious.load_for_components(root, components)
    raise AdapterError(
        AdapterErrorCode.UNSUPPORTED_SOURCE,
        f"unsupported MALICIOUS_PACKAGES_SOURCE scheme {scheme!r}",
        adapter=ADAPTER,
    )


async def kev_catalog(
    uri: str, *, sim_root: Path, http: httpx.AsyncClient, cisa_url: str, enisa_url: str
) -> kev_mod.KevCatalog:
    scheme, netloc, upath, _ = _split(uri)
    if scheme == "sim_kev":
        directory = _sim_dir(sim_root, f"{netloc}{upath}")
        catalog = kev_mod.parse_cisa(json.loads((directory / "cisa_kev.json").read_bytes()))
        enisa = directory / "enisa_exploited.json"
        if enisa.is_file():
            kev_mod.parse_enisa(json.loads(enisa.read_bytes()), catalog)
            catalog.versions["enisa"] = "fixture"
        return catalog
    if scheme == "kev_feeds":
        for url in (cisa_url, enisa_url):
            if not url.startswith("https://"):
                raise AdapterError(
                    AdapterErrorCode.INSECURE_TRANSPORT, f"{url} must use https", adapter=ADAPTER
                )
        catalog = kev_mod.parse_cisa(await get_json(http, cisa_url, adapter=ADAPTER))
        pages = 0
        for page in range(ENISA_MAX_PAGES):
            batch = await get_json(
                http, enisa_url, adapter=ADAPTER, params={"page": page, "size": ENISA_PAGE_SIZE}
            )
            if not batch:
                break
            kev_mod.parse_enisa(batch, catalog)
            pages += 1
            if len(batch) < ENISA_PAGE_SIZE:
                break
        catalog.versions["enisa"] = f"pages={pages}"
        return catalog
    raise AdapterError(
        AdapterErrorCode.UNSUPPORTED_SOURCE,
        f"unsupported KEV_SOURCE scheme {scheme!r}",
        adapter=ADAPTER,
    )
