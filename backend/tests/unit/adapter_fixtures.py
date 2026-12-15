"""Shared helpers for adapter tests: contexts, fake CLI runner, sim-derived payloads."""

from __future__ import annotations

import csv
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import SecretStr

from adapters.base import (
    AdapterContext,
    AdapterCredentials,
    AdapterRecord,
    BaseAdapter,
    CommandResult,
    SourceUri,
)
from app.config import REPO_ROOT

SIM = REPO_ROOT / "sim"
FIXED_NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

ALL_CREDENTIALS = AdapterCredentials(
    servicenow_token=SecretStr("sn-test-token"),
    netbox_token=SecretStr("nb-test-token"),
    kong_admin_token=SecretStr("kong-test-token"),
    apigee_access_token=SecretStr("apigee-test-token"),
    git_specs_token=SecretStr("git-test-token"),
    waf_stream_token=SecretStr("waf-test-token"),
    dtrack_api_key=SecretStr("dt-test-key"),
    pixie_api_key=SecretStr("px-test-key"),
)

Handler = Callable[[httpx.Request], httpx.Response]


@dataclass
class FakeRunner:
    """Records CLI invocations and returns canned results."""

    respond: Callable[[Sequence[str], Mapping[str, str] | None], CommandResult]
    calls: list[tuple[list[str], dict[str, str]]] = field(default_factory=list)

    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_seconds: float
    ) -> CommandResult:
        self.calls.append((list(argv), dict(env or {})))
        return self.respond(argv, env)


def ok(stdout: bytes | str = b"") -> CommandResult:
    data = stdout.encode() if isinstance(stdout, str) else stdout
    return CommandResult(returncode=0, stdout=data, stderr=b"")


def make_context(
    handler: Handler | None = None,
    *,
    runner: FakeRunner | None = None,
    credentials: AdapterCredentials = ALL_CREDENTIALS,
    sim_root: Path = REPO_ROOT,
) -> AdapterContext:
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no network in unit tests", request=request)

    transport = httpx.MockTransport(handler or unreachable)
    return AdapterContext(
        http=httpx.AsyncClient(transport=transport),
        runner=runner or FakeRunner(lambda argv, env: ok()),
        sim_root=sim_root,
        credentials=credentials,
        clock=lambda: FIXED_NOW,
    )


def build[T: BaseAdapter[Any]](cls: type[T], uri: str, context: AdapterContext) -> T:
    return cls(SourceUri.parse(uri), context)


def views(records: Sequence[AdapterRecord]) -> list[dict[str, Any]]:
    return sorted((r.contract_view() for r in records), key=lambda v: json.dumps(v, sort_keys=True))


def cmdb_rows() -> list[dict[str, str]]:
    with (SIM / "data" / "cmdb_assets.csv").open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def waf_rows() -> list[dict[str, Any]]:
    lines = (SIM / "logs" / "waf_access.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def spec_files() -> dict[str, bytes]:
    root = SIM / "specs"
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }
