"""Phase 3 activities end to end, without Temporal, Docker or the CLIs.

The CLIs are replaced by a fake runner that emulates their file contracts; the
store records what would be persisted. What is real: the TARGET_POLICY gate,
the Mode A feeds (sim/), the parsers, classification and row building.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
import yaml

from adapters.base import CommandResult
from app.config import REPO_ROOT, Settings
from intel.api_inventory import path_shape
from intel.models import ApiInventoryItem, Attribution, InfraProfile, TechFinding
from intel.persistence import DiscoveryStore
from intel.tools import ToolBox
from tests.unit.test_intel_api_inventory import SEMGREP_ROUTES, WSDL_READER_OUTPUT
from tests.unit.test_intel_bbot import EVENTS
from workers.activities_api import ApiActivities
from workers.activities_discovery import DiscoveryActivities
from workers.activities_tech import TechActivities
from workers.discovery_runtime import DiscoveryDeps
from workers.discovery_types import DiscoveryRequest, RunRef, StepStatus
from workers.policy_gate import PolicyAuditEvent, PolicyGate

POLICY = REPO_ROOT / "infra" / "target_policy.yml"
LAB_HEADERS = {
    "netbanking": {"server": "nginx/1.24.0", "x-powered-by": "Express"},
    "payments": {"server": "Apache-Coyote/1.1"},
}


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[PolicyAuditEvent] = []

    async def record(self, event: PolicyAuditEvent) -> None:
        self.events.append(event)


class RecordingStore:
    def __init__(self) -> None:
        self.assets: tuple[list[InfraProfile], list[Attribution]] | None = None
        self.tech: list[TechFinding] = []
        self.apis: list[ApiInventoryItem] = []

    async def start_run(self, **_: Any) -> uuid.UUID:
        return uuid.UUID("00000000-0000-0000-0000-000000000001")

    async def save_assets(
        self, run_id: uuid.UUID, profiles: Any, attributions: Any, cmdb: Any
    ) -> int:
        self.assets = (list(profiles), list(attributions))
        return len(profiles)

    async def save_tech(self, run_id: uuid.UUID, findings: Sequence[TechFinding]) -> int:
        self.tech = list(findings)
        return len(findings)

    async def save_cves(self, run_id: uuid.UUID, findings: Sequence[TechFinding]) -> int:
        return 0

    async def save_apis(self, run_id: uuid.UUID, items: Sequence[ApiInventoryItem]) -> int:
        self.apis = list(items)
        return len(items)


class FakeTools:
    """Emulates each CLI's input/output file contract."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    async def run(
        self, argv: Sequence[str], *, env: Mapping[str, str] | None, timeout_seconds: float
    ) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        return self._handle(argv)

    def _handle(self, argv: list[str]) -> CommandResult:
        tool = argv[0]
        if tool == "bbot":
            out = Path(argv[argv.index("-o") + 1]) / argv[argv.index("-n") + 1]
            out.mkdir(parents=True, exist_ok=True)
            (out / "output.json").write_text("\n".join(json.dumps(e) for e in EVENTS))
            return _ok()
        if tool == "wappalyzer-cli":
            capture = json.loads(Path(argv[1]).read_text())
            server = (capture["headers"].get("server") or [""])[0]
            techs = (
                [{"name": "Nginx", "version": "1.24.0", "categories": ["Web servers"]}]
                if "nginx" in server
                else []
            )
            return _ok(json.dumps({"technologies": techs}))
        if tool == "retire":
            Path(argv[argv.index("--outputpath") + 1]).write_text(json.dumps({"data": []}))
            return _ok()
        if tool == "wsdl-reader-cli":
            return _ok(json.dumps(WSDL_READER_OUTPUT))
        if tool == "mitmproxy2swagger":
            har = json.loads(Path(argv[argv.index("-i") + 1]).read_text())
            out = Path(argv[argv.index("-o") + 1])
            seed = yaml.safe_load(out.read_text())
            paths: dict[str, dict[str, Any]] = {}
            for entry in har["log"]["entries"]:
                raw = "/" + entry["request"]["url"].split("://", 1)[1].split("/", 1)[1]
                template = next(
                    (
                        t
                        for t in seed["x-path-templates"]
                        if path_shape(t) == path_shape(raw) or _matches(t, raw)
                    ),
                    raw,
                )
                paths.setdefault(template, {})[entry["request"]["method"].lower()] = {
                    "responses": {}
                }
            seed["paths"] = paths
            out.write_text(yaml.safe_dump(seed))
            return _ok()
        if tool == "openapi-diff":
            documented = json.loads(Path(argv[1]).read_text())["paths"]
            observed = yaml.safe_load(Path(argv[2]).read_text())["paths"]
            doc_keys = {(m.upper(), path_shape(p)) for p, ops in documented.items() for m in ops}
            new = [
                {"pathUrl": p, "method": m.upper()}
                for p, ops in observed.items()
                for m in ops
                if (m.upper(), path_shape(p)) not in doc_keys
            ]
            Path(argv[argv.index("--json") + 1]).write_text(json.dumps({"newEndpoints": new}))
            return _ok()
        if tool == "semgrep":
            return _ok(json.dumps(SEMGREP_ROUTES))
        raise AssertionError(f"unexpected tool {tool}")


def _matches(template: str, raw: str) -> bool:
    t, r = template.strip("/").split("/"), raw.strip("/").split("/")
    return len(t) == len(r) and all(a == b or a.startswith("{") for a, b in zip(t, r, strict=True))


def _ok(stdout: str = "") -> CommandResult:
    return CommandResult(returncode=0, stdout=stdout.encode(), stderr=b"")


def _lab_handler(request: httpx.Request) -> httpx.Response:
    host = request.url.host
    assert host.endswith(".labbank.local"), f"live fetch outside the lab: {request.url}"
    service = host.split(".")[0]
    return httpx.Response(
        200, headers=LAB_HEADERS.get(service, {"server": "uvicorn"}), json={"ok": True}
    )


def _archive_must_not_be_called(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"archive request during a lab run: {request.url}")


def deps(
    tmp_path: Path, *, passive_only: bool, archive: Any = _archive_must_not_be_called
) -> DiscoveryDeps:
    settings = Settings.model_validate(
        {"DISCOVERY_ARTIFACT_DIR": str(tmp_path), "PASSIVE_ONLY": passive_only}
    )
    return DiscoveryDeps(
        settings=settings,
        gate=PolicyGate.from_path(POLICY, global_passive_only=passive_only),
        audit=RecordingAudit(),
        store=cast(DiscoveryStore, RecordingStore()),
        archive_http=httpx.AsyncClient(transport=httpx.MockTransport(archive)),
        lab_http=httpx.AsyncClient(transport=httpx.MockTransport(_lab_handler)),
        feeds_http=httpx.AsyncClient(transport=httpx.MockTransport(_archive_must_not_be_called)),
        tools=ToolBox(cast(Any, FakeTools())),
    )


LAB = RunRef(
    run_id="00000000-0000-0000-0000-000000000001",
    policy_hash="x" * 64,
    request=DiscoveryRequest(
        domains=("labbank.local",), passive_sources=False, lab_hosts_from_cmdb=True
    ),
)


async def test_lab_run_end_to_end(tmp_path: Path) -> None:
    d = deps(tmp_path, passive_only=False)
    discovery, tech, apis = DiscoveryActivities(d), TechActivities(d), ApiActivities(d)

    passive = await discovery.passive_sources(LAB)
    assert passive.status is StepStatus.SKIPPED
    captures = await discovery.collect_captures(LAB)
    assert captures.counts["lab_fetches"] >= 4
    assets = await discovery.map_assets(LAB)
    assert assets.counts["shadow_assets"] == 0  # every lab host is in the CMDB
    tech_step = await tech.fingerprint_tech(LAB)
    assert tech_step.counts["tech_detections"] > 0
    api_step = await apis.inventory_apis(LAB)

    # PRD AC-3 through the real activity pipeline.
    assert api_step.counts["shadow_apis"] == 2
    store = cast(RecordingStore, d.store)
    shadows = sorted((i.operations[0].method, i.base_path) for i in store.apis if i.is_shadow)
    assert shadows == [
        ("GET", "/payments/v2/debug/ledger/{id}"),
        ("POST", "/payments/v2/internal/refund-override"),
    ]
    # Every live fetch was an audited, allowed http_fetch on the lab scope.
    audit = cast(RecordingAudit, d.audit).events
    assert audit
    assert {e.action for e in audit} == {"policy.http_fetch.allow"}
    # Tech from several layers reached the store, all within T3.1 bounds.
    layers = {layer for f in store.tech for layer in f.source_layer.split("+")}
    assert {
        "sbom",
        "host_inventory",
        "runtime_ebpf",
        "cloud_inventory",
        "http_header_versioned",
    } <= layers
    assert all(0.40 <= f.confidence <= 1.0 for f in store.tech)


async def test_lab_fetch_refused_when_passive_switch_on(tmp_path: Path) -> None:
    d = deps(tmp_path, passive_only=True)
    step = await DiscoveryActivities(d).collect_captures(LAB)
    assert step.counts["lab_fetches"] == 0
    assert any("GLOBAL_PASSIVE_ONLY" in n for n in step.notes)
    assert {e.action for e in cast(RecordingAudit, d.audit).events} == {"policy.http_fetch.deny"}


def _archive(request: httpx.Request) -> httpx.Response:
    assert request.url.host in {"urlscan.io", "web.archive.org"}, request.url
    if "/api/v1/search/" in str(request.url):
        return httpx.Response(200, json={"results": []})
    return httpx.Response(404)


async def test_passive_run_uses_gated_bbot_and_archives_only(tmp_path: Path) -> None:
    d = deps(tmp_path, passive_only=True, archive=_archive)
    run = RunRef(
        run_id="00000000-0000-0000-0000-000000000002",
        policy_hash="x" * 64,
        request=DiscoveryRequest(domains=("au.bank.in",)),
    )
    discovery = DiscoveryActivities(d)
    step = await discovery.passive_sources(run)
    assert step.counts["hosts"] >= 4
    bbot_argv = cast(FakeTools, d.tools.runner).calls[0]
    assert bbot_argv[bbot_argv.index("-rf") + 1] == "passive"
    assert "--no-deps" in bbot_argv
    actions = [e.action for e in cast(RecordingAudit, d.audit).events]
    assert actions == ["policy.bbot.allow", "policy.urlscan.allow"]

    captures = await discovery.collect_captures(run)
    assert captures.counts["lab_fetches"] == 0  # au.bank.in is never fetched by praman
    await discovery.map_assets(run)
    store = cast(RecordingStore, d.store)
    assert store.assets is not None
    shadows = {a.fqdn for a in store.assets[1] if a.is_shadow}
    assert "portal.au.bank.in" in shadows  # discovered, under au.bank.in, absent from the CMDB


@pytest.mark.parametrize("bad", ["../../etc", "not-a-uuid"])
def test_artifact_store_rejects_crafted_run_ids(tmp_path: Path, bad: str) -> None:
    d = deps(tmp_path, passive_only=True)
    with pytest.raises(ValueError, match="badly formed"):
        d.artifacts.run_dir(bad)
