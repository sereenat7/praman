"""Phase 3 L1 activities: run bookkeeping, passive discovery, captures, asset mapping.

AC-1 enforcement points in this module:

* BBOT runs only after ``PolicyGate.enforce_bbot`` (audited) accepts the exact
  argv, which always carries ``-rf passive --no-deps`` for au.bank.in;
* URLScan.io is used through ``enforce_urlscan(..., SEARCH)`` only;
* praman fetches a page itself only after ``enforce_http_fetch`` (audited)
  allows that URL; for passive-only scopes pages come from archives, whose
  client refuses every non-archive host (``intel.archives.archive_get``).
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import BaseModel, ConfigDict
from temporalio import activity

from adapters.base import AdapterError, AssetRecord, CloudResource
from adapters.registry import adapter_runtime
from db.models import ScanStatus
from intel import archives
from intel.archives import UrlscanHit
from intel.attribution import attribute
from intel.bbot import build_invocation, load_bbot_secrets, output_file, parse_events
from intel.confidence import CONFIDENCE_TABLE_VERSION
from intel.infra import build_profiles
from intel.models import (
    CapturedResponse,
    DnsRecord,
    Evidence,
    HostObservation,
    TlsCertificate,
)
from intel.tools import BBOT, parse_json_lines
from workers.discovery_runtime import (
    SYSTEM_ACTOR,
    DiscoveryDeps,
    activity_errors,
    heartbeating,
    run_uuid,
)
from workers.discovery_types import (
    DiscoveryRequest,
    FinishRequest,
    RunRef,
    StepResult,
    StepStatus,
)
from workers.policy_gate import PolicyViolationError, UrlscanOperation


class BbotExtras(BaseModel):
    """Non-host outputs of BBOT kept for attribution and tech detection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    technologies: tuple[tuple[str, str, Evidence], ...] = ()
    emails: tuple[str, ...] = ()
    code_repositories: tuple[str, ...] = ()
    findings: tuple[Evidence, ...] = ()


class HostCertificates(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fqdn: str
    certificates: tuple[TlsCertificate, ...]


class DiscoveryActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    # ------------------------------------------------------------------ run bookkeeping

    @activity.defn(name="discovery.start_run")
    async def start_run(self, request: DiscoveryRequest) -> RunRef:
        async with activity_errors():
            scope = ",".join(request.domains)
            run_id = await self.deps.store.start_run(
                target_scope=scope, mode=request.mode, policy_hash=self.deps.gate.policy_hash
            )
            return RunRef(
                run_id=str(run_id), policy_hash=self.deps.gate.policy_hash, request=request
            )

    @activity.defn(name="discovery.finish_run")
    async def finish_run(self, finish: FinishRequest) -> None:
        async with activity_errors():
            await self.deps.store.finish_run(
                run_uuid(finish.run.run_id),
                status=ScanStatus(finish.status),
                summary={
                    "confidence_table_version": CONFIDENCE_TABLE_VERSION,
                    "steps": [s.model_dump(mode="json") for s in finish.steps],
                    "errors": list(finish.errors),
                },
            )

    # ------------------------------------------------------------------ T1.1 passive sources

    @activity.defn(name="discovery.passive_sources")
    async def passive_sources(self, run: RunRef) -> StepResult:
        """BBOT passive + URLScan.io search. Writes ``hosts``, ``bbot_extras``,
        ``urlscan_hits`` and ``certificates`` artifacts."""
        request = run.request
        store = self.deps.artifacts
        if not request.passive_sources:
            for name in ("hosts", "bbot_extras", "urlscan_hits", "certificates"):
                store.write(run.run_id, name, [])
            return StepResult(step="passive_sources", status=StepStatus.SKIPPED)
        notes: list[str] = []
        async with activity_errors():
            hosts, extras = await self._bbot(run)
            hits: list[UrlscanHit] = []
            try:
                hits = await self._urlscan(run)
            except AdapterError as exc:
                if not exc.retryable:
                    notes.append(f"urlscan.io skipped: {exc.message}")
                else:
                    raise
            merged = _merge_hosts([*hosts, *(_host_from_hit(h) for h in hits)])
            certs: dict[str, list[TlsCertificate]] = defaultdict(list)
            for hit in hits:
                if hit.tls is not None and hit.tls not in certs[hit.fqdn]:
                    certs[hit.fqdn].append(hit.tls)
            store.write(run.run_id, "hosts", merged)
            store.write(run.run_id, "bbot_extras", [extras])
            store.write(run.run_id, "urlscan_hits", hits)
            store.write(
                run.run_id,
                "certificates",
                [HostCertificates(fqdn=k, certificates=tuple(v)) for k, v in sorted(certs.items())],
            )
            return StepResult(
                step="passive_sources",
                counts={"hosts": len(merged), "urlscan_scans": len(hits)},
                notes=tuple(notes),
            )

    async def _bbot(self, run: RunRef) -> tuple[list[HostObservation], BbotExtras]:
        deps = self.deps
        rules = deps.gate.policy.bbot
        out_dir = deps.artifacts.run_dir(run.run_id) / "bbot"
        out_dir.mkdir(exist_ok=True, mode=0o700)
        invocation = build_invocation(
            run.request.domains,
            rules=rules,
            output_dir=str(out_dir),
            scan_name="passive",
            secrets=load_bbot_secrets(
                deps.settings.bbot_secrets_path, allowlist=rules.passive_module_allowlist
            ),
        )
        await deps.gate.enforce_bbot(
            invocation,
            actor=run.request.actor or SYSTEM_ACTOR,
            role=run.request.role,
            audit=deps.audit,
        )
        async with heartbeating():
            await deps.tools.run(
                invocation.to_argv(BBOT),
                timeout_seconds=deps.settings.scanner_tool_timeout_seconds,
            )
        events_file = output_file(out_dir, "passive")
        events = (
            parse_json_lines(events_file.read_bytes(), tool="bbot") if events_file.exists() else []
        )
        parsed = parse_events(events, root_domains=run.request.domains)
        extras = BbotExtras(
            technologies=parsed.technologies,
            emails=parsed.emails,
            code_repositories=parsed.code_repositories,
            findings=parsed.findings,
        )
        return list(parsed.hosts), extras

    async def _urlscan(self, run: RunRef) -> list[UrlscanHit]:
        deps = self.deps
        await deps.gate.enforce_urlscan(
            list(run.request.domains),
            operation=UrlscanOperation.SEARCH,
            actor=run.request.actor or SYSTEM_ACTOR,
            role=run.request.role,
            audit=deps.audit,
        )
        api_key = (
            deps.settings.urlscan_api_key.get_secret_value()
            if deps.settings.urlscan_api_key
            else None
        )
        hits: list[UrlscanHit] = []
        for domain in run.request.domains:
            hits += await archives.urlscan_search(deps.archive_http, domain, api_key=api_key)
        return hits

    # ------------------------------------------------------------------ captures (T3.1 input)

    @activity.defn(name="discovery.collect_captures")
    async def collect_captures(self, run: RunRef) -> StepResult:
        """Third-party captures for passive scopes; gated live fetch for the lab scope."""
        deps = self.deps
        store = deps.artifacts
        async with activity_errors():
            hosts = store.read(run.run_id, "hosts", HostObservation)
            hits = store.read(run.run_id, "urlscan_hits", UrlscanHit)
            lab_hosts: list[str] = []
            if run.request.lab_hosts_from_cmdb:
                lab_hosts = [a.fqdn for a in await self._cmdb_in_scope(run)]
            captures: list[CapturedResponse] = []
            notes: list[str] = []
            now = deps.now()

            # Lab scope: praman fetches the page itself, one audited gate decision per URL.
            for fqdn in lab_hosts:
                url = f"http://{fqdn}/healthz"
                try:
                    await deps.gate.enforce_http_fetch(
                        [url], actor=SYSTEM_ACTOR, role=run.request.role, audit=deps.audit, at=now
                    )
                except PolicyViolationError as exc:
                    notes.append(f"{fqdn}: live fetch refused ({exc.code.value})")
                    continue
                capture = await archives.lab_fetch(deps.lab_http, url, now=now)
                if capture is not None:
                    captures.append(capture)

            # Passive scopes: latest stored urlscan.io scan per host, else the Wayback Machine.
            api_key = (
                deps.settings.urlscan_api_key.get_secret_value()
                if deps.settings.urlscan_api_key
                else None
            )
            latest: dict[str, UrlscanHit] = {}
            for hit in hits:
                if hit.fqdn not in latest or hit.scanned_at > latest[hit.fqdn].scanned_at:
                    latest[hit.fqdn] = hit
            budget = deps.settings.max_capture_hosts
            async with heartbeating():
                for hit in sorted(latest.values(), key=lambda h: h.fqdn)[:budget]:
                    capture = await archives.urlscan_capture(
                        deps.archive_http, hit, api_key=api_key
                    )
                    if capture is not None:
                        captures.append(capture)
                remaining = max(0, budget - len(latest))
                in_scope = [h.fqdn for h in hosts if "in-scope" in h.tags and h.fqdn not in latest][
                    :remaining
                ]
                for fqdn in in_scope:
                    capture = await archives.wayback_capture(deps.archive_http, fqdn)
                    if capture is not None:
                        captures.append(capture)
            store.write(run.run_id, "captures", captures)
            return StepResult(
                step="collect_captures",
                counts={
                    "captures": len(captures),
                    "lab_fetches": sum(1 for c in captures if c.source == "lab_fetch"),
                },
                notes=tuple(notes),
            )

    # ------------------------------------------------------------------ T1.2 + T1.3

    @activity.defn(name="discovery.map_assets")
    async def map_assets(self, run: RunRef) -> StepResult:
        deps = self.deps
        store = deps.artifacts
        async with activity_errors():
            hosts = store.read(run.run_id, "hosts", HostObservation)
            captures = store.read(run.run_id, "captures", CapturedResponse)
            certs = {
                c.fqdn: list(c.certificates)
                for c in store.read(run.run_id, "certificates", HostCertificates)
            }
            extras = (store.read(run.run_id, "bbot_extras", BbotExtras) or [BbotExtras()])[0]
            cmdb, cloud = await self._cmdb_and_cloud()
            if run.request.lab_hosts_from_cmdb:
                hosts = _merge_hosts(
                    [*hosts, *(_host_from_cmdb(a) for a in _in_domains(cmdb, run.request))]
                )
            profiles = build_profiles(
                hosts,
                registered_domains=run.request.domains,
                captures=captures,
                certificates=certs,
                cloud=cloud,
            )
            attributions = attribute(
                hosts,
                cmdb,
                registered_domains=run.request.domains,
                certificates=certs,
                captures=captures,
                emails=extras.emails,
                code_repositories=extras.code_repositories,
            )
            written = await deps.store.save_assets(
                run_uuid(run.run_id), profiles, attributions, _in_domains(cmdb, run.request)
            )
            store.write(run.run_id, "hosts", hosts)
            return StepResult(
                step="map_assets",
                counts={
                    "asset_snapshots": written,
                    "discovered_hosts": len(profiles),
                    "shadow_assets": sum(1 for a in attributions if a.is_shadow),
                    "shadow_candidates": sum(
                        1
                        for a in attributions
                        if not a.in_cmdb and not a.is_shadow and a.confidence > 0
                    ),
                },
            )

    # ------------------------------------------------------------------ helpers

    async def _cmdb_and_cloud(self) -> tuple[list[AssetRecord], list[CloudResource]]:
        async with adapter_runtime(
            self.deps.settings, http=self.deps.feeds_http, runner=self.deps.tools.runner
        ) as feeds:
            cmdb = await feeds.asset_inventory.collect()
            cloud = await feeds.cloud_inventory.collect()
        return cmdb, cloud

    async def _cmdb_in_scope(self, run: RunRef) -> list[AssetRecord]:
        cmdb, _ = await self._cmdb_and_cloud()
        return _in_domains(cmdb, run.request)


def _in_domains(cmdb: list[AssetRecord], request: DiscoveryRequest) -> list[AssetRecord]:
    return [
        a for a in cmdb if any(a.fqdn == d or a.fqdn.endswith("." + d) for d in request.domains)
    ]


def _host_from_hit(hit: UrlscanHit) -> HostObservation:
    records = (
        (DnsRecord(name=hit.fqdn, record_type="A", value=hit.ip),)
        if hit.ip and ":" not in hit.ip
        else ()
    )
    return HostObservation(
        fqdn=hit.fqdn,
        sources=("urlscan:search",),
        records=records,
        urls=(hit.url,),
        evidence=(archives.urlscan_evidence(hit),),
    )


def _host_from_cmdb(asset: AssetRecord) -> HostObservation:
    records = (
        (DnsRecord(name=asset.fqdn, record_type="A", value=asset.ip_address),)
        if asset.ip_address and ":" not in asset.ip_address
        else ()
    )
    return HostObservation(
        fqdn=asset.fqdn,
        sources=("cmdb",),
        records=records,
        tags=("in-scope",),
        evidence=(Evidence(source="cmdb", kind="configuration_item", value=asset.fqdn),),
    )


def _merge_hosts(hosts: list[HostObservation]) -> list[HostObservation]:
    merged: dict[str, HostObservation] = {}
    for host in hosts:
        current = merged.get(host.fqdn)
        if current is None:
            merged[host.fqdn] = host
            continue
        merged[host.fqdn] = current.model_copy(
            update={
                "sources": tuple(sorted({*current.sources, *host.sources})),
                "records": tuple(dict.fromkeys([*current.records, *host.records])),
                "ports": tuple(dict.fromkeys([*current.ports, *host.ports])),
                "urls": tuple(sorted({*current.urls, *host.urls}))[:200],
                "tags": tuple(sorted({*current.tags, *host.tags})),
                "asns": tuple(dict.fromkeys([*current.asns, *host.asns])),
                "azure_tenant_ids": tuple(
                    sorted({*current.azure_tenant_ids, *host.azure_tenant_ids})
                ),
                "evidence": tuple(dict.fromkeys([*current.evidence, *host.evidence]))[:20],
            }
        )
    return [merged[k] for k in sorted(merged)]


__all__ = ["BbotExtras", "DiscoveryActivities", "HostCertificates"]
