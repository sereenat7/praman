"""Dual-mode osquery / Coroot readers."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from adapters.base import AdapterError, AdapterErrorCode
from app.config import REPO_ROOT
from intel.runtime_sources import read_coroot_applications, read_osquery_results


def test_sim_osquery_log() -> None:
    rows = read_osquery_results("sim_osquery://sim/data/osquery_results.log", sim_root=REPO_ROOT)
    assert len(rows) == 10
    assert rows[0]["hostIdentifier"] == "payments.labbank.local"


@pytest.mark.parametrize(
    ("uri", "code"),
    [
        ("sim_osquery://sim/../backend/pyproject.toml", AdapterErrorCode.PATH_OUTSIDE_SIM_ROOT),
        ("sim_osquery://sim/data/absent.log", AdapterErrorCode.NOT_FOUND),
        ("osquery_log://relative/path.log", AdapterErrorCode.INVALID_SOURCE_URI),
        ("ftp://x/y", AdapterErrorCode.UNSUPPORTED_SOURCE),
    ],
)
def test_osquery_source_errors(uri: str, code: AdapterErrorCode) -> None:
    with pytest.raises(AdapterError) as exc:
        read_osquery_results(uri, sim_root=REPO_ROOT)
    assert exc.value.code is code


def test_live_osquery_log_absolute_path(tmp_path: Path) -> None:
    log = tmp_path / "osqueryd.results.log"
    log.write_text('{"name":"os_version","hostIdentifier":"h","columns":{"name":"X"}}\n')
    assert (
        read_osquery_results(f"osquery_log://{log}", sim_root=REPO_ROOT)[0]["hostIdentifier"] == "h"
    )


async def test_sim_coroot() -> None:
    async with httpx.AsyncClient() as http:
        apps = await read_coroot_applications(
            "sim_coroot://sim/data/coroot_applications.json",
            sim_root=REPO_ROOT,
            http=http,
            api_key=None,
        )
    assert {a["name"] for a in apps} == {
        "payments-service",
        "netbanking-web",
        "corebanking-soap",
        "customer-graphql",
    }


async def test_live_coroot_uses_https_and_bearer() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.scheme == "https"
        assert request.headers["Authorization"] == "Bearer k"
        return httpx.Response(200, json=[{"name": "payments-service", "types": ["java"]}])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        apps = await read_coroot_applications(
            "coroot://coroot.bank.internal/api/project/p1/overview/applications",
            sim_root=REPO_ROOT,
            http=http,
            api_key="k",
        )
    assert apps[0]["types"] == ["java"]


async def test_live_coroot_auth_failure() -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(401))
    ) as http:
        with pytest.raises(AdapterError) as exc:
            await read_coroot_applications(
                "coroot://c/api", sim_root=REPO_ROOT, http=http, api_key=None
            )
    assert exc.value.code is AdapterErrorCode.UNAUTHORIZED
