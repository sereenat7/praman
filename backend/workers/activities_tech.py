"""Phase 3 T3.1 activity: full-stack technology detection.

Offline analysis only: wappalyzergo and retire.js read captured responses from
the run's artifacts (third-party captures for passive scopes, gated lab
fetches for the lab). Inventories come from the dual-mode feeds (SBOM, cloud)
and the runtime feeds (osquery, Coroot); syft/cdxgen generate SBOMs for the
configured Mode B targets.
"""

from __future__ import annotations

import json
from pathlib import Path

from temporalio import activity

from adapters.base import AssetRecord, SbomComponent
from adapters.registry import adapter_runtime
from intel import fingerprint
from intel.models import CapturedResponse, HostObservation, TechFinding
from intel.runtime_sources import read_coroot_applications, read_osquery_results
from intel.tools import CDXGEN, RETIRE, SYFT, WAPPALYZER, parse_json, workdir
from workers.activities_discovery import BbotExtras
from workers.discovery_runtime import DiscoveryDeps, activity_errors, heartbeating, run_uuid
from workers.discovery_types import RunRef, StepResult


class TechActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    @activity.defn(name="discovery.fingerprint_tech")
    async def fingerprint_tech(self, run: RunRef) -> StepResult:
        deps = self.deps
        store = deps.artifacts
        now = deps.now()
        async with activity_errors():
            captures = store.read(run.run_id, "captures", CapturedResponse)
            hosts = store.read(run.run_id, "hosts", HostObservation)
            extras = (store.read(run.run_id, "bbot_extras", BbotExtras) or [BbotExtras()])[0]
            async with adapter_runtime(
                deps.settings, http=deps.feeds_http, runner=deps.tools.runner
            ) as feeds:
                cmdb = await feeds.asset_inventory.collect()
                sboms = await feeds.sboms.collect()
                cloud = await feeds.cloud_inventory.collect()
            known = {h.fqdn for h in hosts} | {a.fqdn for a in cmdb}

            findings: list[TechFinding] = []
            async with heartbeating():
                for capture in captures:
                    findings += fingerprint.header_findings(capture, now=now)
                    findings += await self._wappalyzer(capture)
                findings += await self._retire(captures)
                findings += await self._generated_sboms(cmdb)
            for host in hosts:
                findings += fingerprint.edge_findings(
                    host, [c for c in captures if c.fqdn == host.fqdn], cloud, now=now
                )
            findings += fingerprint.passive_findings(extras.technologies, hosts)
            findings += fingerprint.sbom_findings(sboms, cmdb)
            findings += fingerprint.osquery_findings(
                read_osquery_results(
                    deps.settings.host_inventory_source, sim_root=deps.settings.sim_root
                )
            )
            findings += fingerprint.coroot_findings(
                await read_coroot_applications(
                    deps.settings.runtime_service_map_source,
                    sim_root=deps.settings.sim_root,
                    http=deps.feeds_http,
                    api_key=(
                        deps.settings.coroot_api_key.get_secret_value()
                        if deps.settings.coroot_api_key
                        else None
                    ),
                ),
                cmdb,
            )
            findings += fingerprint.cloud_findings(cloud, known)
            merged = fingerprint.merge(f for f in findings if f.fqdn in known)
            written = await deps.store.save_tech(run_uuid(run.run_id), merged)
            written_cves = await deps.store.save_cves(run_uuid(run.run_id), merged)
            by_layer: dict[str, int] = {}
            for f in merged:
                for layer in f.source_layer.split("+"):
                    by_layer[layer] = by_layer.get(layer, 0) + 1
            return StepResult(
                step="fingerprint_tech",
                counts={
                    "tech_detections": written,
                    "cve_findings": written_cves,
                    **{f"layer.{k}": v for k, v in by_layer.items()},
                },
            )

    async def _wappalyzer(self, capture: CapturedResponse) -> list[TechFinding]:
        with workdir("praman-wap-") as tmp:
            path = tmp / "capture.json"
            path.write_text(json.dumps(fingerprint.wappalyzer_input(capture)), encoding="utf-8")
            output = await self.deps.tools.run_json([WAPPALYZER, str(path)])
        return fingerprint.parse_wappalyzer(capture, output or {}, now=self.deps.now())

    async def _retire(self, captures: list[CapturedResponse]) -> list[TechFinding]:
        files = fingerprint.script_files(captures)
        if not files:
            return []
        with workdir("praman-retire-") as tmp:
            scripts = tmp / "scripts"
            scripts.mkdir()
            for name, (_origin, content) in files.items():
                (scripts / name).write_text(content, encoding="utf-8")
            report_path = tmp / "retire.json"
            await self.deps.tools.run(
                [RETIRE, "--path", str(scripts), "--outputformat", "json",
                 "--outputpath", str(report_path), "--exitwith", "0"],
            )  # fmt: skip
            report = (
                parse_json(report_path.read_bytes(), tool=RETIRE) if report_path.exists() else {}
            )
        return fingerprint.parse_retire(
            report or {}, {k: v[0] for k, v in files.items()}, now=self.deps.now()
        )

    async def _generated_sboms(self, cmdb: list[AssetRecord]) -> list[TechFinding]:
        """syft (container images) / cdxgen (source trees) for SBOM_GENERATION_TARGETS."""
        targets = [
            t.strip() for t in self.deps.settings.sbom_generation_targets.split(",") if t.strip()
        ]
        findings: list[TechFinding] = []
        hosts_by_app: dict[str, list[str]] = {}
        for asset in cmdb:
            if asset.application:
                hosts_by_app.setdefault(asset.application, []).append(asset.fqdn)
        for target in targets:
            ref, _, application = target.rpartition("@")
            if not ref or not application:
                raise ValueError(
                    f"SBOM_GENERATION_TARGETS entry {target!r} must be <ref>@<application>"
                )
            if ref.startswith("dir:"):
                with workdir("praman-cdx-") as tmp:
                    out = tmp / "bom.json"
                    await self.deps.tools.run([CDXGEN, "-o", str(out), str(Path(ref[4:]))])
                    document = parse_json(out.read_bytes(), tool=CDXGEN)
                source = f"cdxgen:{ref[4:]}"
            else:
                result = await self.deps.tools.run([SYFT, ref, "-o", "cyclonedx-json", "-q"])
                document = parse_json(result.stdout, tool=SYFT)
                source = f"syft:{ref}"
            components = fingerprint.parse_cyclonedx_components(document or {})
            sbom_like = [
                SbomComponent(
                    type=c["type"] or "library",
                    name=c["name"] or "",
                    version=c["version"],
                    group=c["group"],
                    purl=c["purl"],
                )
                for c in components
            ]
            for fqdn in hosts_by_app.get(application, []):
                findings += fingerprint.sbom_findings_for_components(fqdn, sbom_like, source=source)
        return findings
