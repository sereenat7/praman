"""Phase 4 end-to-end vulnerability and environment-classification activity."""

from __future__ import annotations

import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio import activity

from adapters.base import AdapterError, AssetRecord, SbomDocument, TrafficEvent
from adapters.registry import adapter_runtime
from app.config import Settings
from db.models import ApiSnapshot
from db.vulnerability_repo import VulnerabilityRepository
from intel.models import CapturedResponse, HostObservation
from intel.tools import workdir
from ml import cve_judge, env_classifier, env_features, train_env
from ml import remediation as remediation_ml
from ml.llm_client import PrivateLlmClient
from vuln import (
    dedup,
    dtrack,
    feeds,
    guarddog,
    license_policy,
    osv_malicious,
    passive_misconfig,
    reconcile,
    trivy,
)
from vuln.models import Finding, Observation
from vuln.sbom import AssetComponent, components_by_asset
from workers.discovery_runtime import (
    DiscoveryDeps,
    activity_errors,
    heartbeating,
    run_uuid,
)
from workers.discovery_types import RunRef, StepResult


def _json_mapping(value: Any, source: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{source} returned JSON that is not an object")
    return value


def _guarddog_targets(components: list[AssetComponent]) -> list[AssetComponent]:
    unique: dict[tuple[str, str | None, str | None], AssetComponent] = {}
    for item in components:
        component = item.component
        key = (component.purl or component.name, component.version, component.ecosystem)
        current = unique.get(key)
        if current is None:
            unique[key] = item
        elif current.component != component:
            unique[key] = current
    return list(unique.values())


def _config_targets(settings: Settings) -> list[Path]:
    root = settings.sim_root.resolve()
    targets: list[Path] = []
    for raw in settings.trivy_config_targets.split(","):
        value = raw.strip()
        if not value:
            continue
        path = (Path(value) if Path(value).is_absolute() else root / value).resolve()
        if path != root and root not in path.parents:
            raise ValueError(f"Trivy config target escapes SIM_ROOT: {value}")
        if not path.exists():
            raise FileNotFoundError(f"Trivy config target does not exist: {path}")
        targets.append(path)
    return targets


class VulnerabilityActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    @activity.defn(name="vulnerability.scan")
    async def scan(self, run: RunRef) -> StepResult:
        deps = self.deps
        settings = deps.settings
        async with activity_errors(), heartbeating():
            async with adapter_runtime(
                settings, http=deps.feeds_http, runner=deps.tools.runner
            ) as adapters:
                cmdb = await adapters.asset_inventory.collect()
                sboms = await adapters.sboms.collect()
                traffic = await adapters.traffic_telemetry.collect()

            hosts = deps.artifacts.read(run.run_id, "hosts", HostObservation)
            captures = deps.artifacts.read(run.run_id, "captures", CapturedResponse)
            components = components_by_asset(sboms, cmdb)
            observations: list[Observation] = passive_misconfig.extract(captures, hosts)
            observations.extend(await self._trivy(sboms, cmdb, components))
            observations.extend(await self._malicious_packages(components))
            guarddog_count, guarddog_skipped = await self._guarddog(components)
            observations.extend(guarddog_skipped.pop("observations", []))
            dtrack_observations, policy_hash = await self._dependency_track(sboms, cmdb)
            observations.extend(dtrack_observations)
            catalog = await feeds.kev_catalog(
                settings.kev_source,
                sim_root=settings.sim_root,
                http=deps.feeds_http,
                cisa_url=settings.cisa_kev_url,
                enisa_url=settings.enisa_exploited_url,
            )

            env_results = await self._classify(
                cmdb=cmdb,
                hosts=hosts,
                captures=captures,
                traffic=traffic,
            )
            api_auth = await self._api_auth(run_uuid(run.run_id))
            edge_by_host = {
                host.fqdn: {
                    "tags": [
                        tag
                        for tag in host.tags
                        if tag.lower().startswith(("cdn-", "waf-", "cloud-"))
                    ]
                }
                for host in hosts
            }
            env_by_host = {result.fqdn: result.label.value for result in env_results}
            cmdb_by_host = {asset.fqdn: asset for asset in cmdb}

            dedup_result = dedup.deduplicate(observations, catalog)
            findings, applicability = await self._judge(
                dedup_result.findings,
                env_by_host=env_by_host,
                cmdb_by_host=cmdb_by_host,
                edge_by_host=edge_by_host,
                api_auth=api_auth,
            )
            guidance = await self._remediation(findings)
            persisted = await VulnerabilityRepository(self._session_factory()).persist(
                run_uuid(run.run_id),
                findings,
                guidance,
                env_results,
                applicability,
            )
            duplicate_rate = str(dedup_result.duplicate_rate())
            notes = [
                f"duplicate_rate={duplicate_rate}",
                f"guarddog_scans={guarddog_count}",
                f"guarddog_skipped={guarddog_skipped['count']}",
                f"guarddog_failed={len(guarddog_skipped['failed'])}",
                f"kev_versions={catalog.versions}",
            ]
            if policy_hash:
                notes.append(f"license_policy_sha256={policy_hash}")
            return StepResult(
                step="vulnerability",
                counts={
                    "sboms": len(sboms),
                    "components": len(components),
                    "observations": len(observations),
                    "findings": len(findings),
                    "remediation_guidance": persisted["guidance"],
                    "environment_classifications": persisted["classifications"],
                    "guarddog_scans": guarddog_count,
                    "persisted_findings": persisted["findings"],
                },
                notes=tuple(notes),
            )

    async def _trivy(
        self,
        sboms: list[SbomDocument],
        cmdb: list[AssetRecord],
        components: list[AssetComponent],
    ) -> list[Observation]:
        settings = self.deps.settings
        hosts_by_app: dict[str, list[str]] = defaultdict(list)
        for asset in cmdb:
            if asset.application and asset.fqdn not in hosts_by_app[asset.application]:
                hosts_by_app[asset.application].append(asset.fqdn)
        for component in components:
            if component.fqdn not in hosts_by_app[component.application]:
                hosts_by_app[component.application].append(component.fqdn)
        reports: list[trivy.TrivyReport] = []
        for sbom in sboms:
            activity.heartbeat()
            with workdir("praman-trivy-sbom-") as directory:
                path = directory / "bom.json"
                path.write_bytes(sbom.content)
                output = await self.deps.tools.run_json(
                    trivy.sbom_argv(
                        str(path),
                        offline=settings.trivy_offline,
                        db_repository=settings.trivy_db_repository,
                    )
                )
            reports.append(
                trivy.parse(
                    _json_mapping(output, "trivy sbom"),
                    hosts=sorted(hosts_by_app.get(sbom.project_name, [])),
                    artifact=f"{sbom.project_name} sha256={sbom.sha256[:16]}",
                )
            )
        for configured in settings.trivy_image_targets.split(","):
            target = configured.strip()
            if not target:
                continue
            image, separator, application = target.rpartition("@")
            if not separator or not image or not application:
                raise ValueError(
                    "TRIVY_IMAGE_TARGETS entries must use <image-reference>@<application>"
                )
            activity.heartbeat()
            output = await self.deps.tools.run_json(
                trivy.image_argv(
                    image,
                    offline=settings.trivy_offline,
                    db_repository=settings.trivy_db_repository,
                )
            )
            reports.append(
                trivy.parse(
                    _json_mapping(output, "trivy image"),
                    hosts=sorted(hosts_by_app.get(application, [])),
                    artifact=f"{image} ({application})",
                )
            )
        for config_target in _config_targets(settings):
            activity.heartbeat()
            output = await self.deps.tools.run_json(trivy.config_argv(str(config_target)))
            reports.append(
                trivy.parse(
                    _json_mapping(output, "trivy config"),
                    hosts=[],
                    artifact=str(config_target),
                    location=str(config_target),
                )
            )
        merged = trivy.merge_reports(reports)
        observations = reconcile.flag_backports(merged.observations, merged)
        return observations

    async def _malicious_packages(self, components: list[AssetComponent]) -> list[Observation]:
        settings = self.deps.settings
        index = await feeds.malicious_index(
            settings.malicious_packages_source,
            sim_root=settings.sim_root,
            components=components,
            runner=self.deps.tools.runner,
            cache_dir=settings.malicious_packages_cache_dir,
            timeout_seconds=settings.adapter_command_timeout_seconds,
        )
        return osv_malicious.match(index, components)

    async def _guarddog(self, components: list[AssetComponent]) -> tuple[int, dict[str, Any]]:
        settings = self.deps.settings
        if not settings.guarddog_enabled:
            return 0, {"count": 0, "failed": [], "observations": []}
        targets = _guarddog_targets(components)[: settings.guarddog_max_packages]
        observations: list[Observation] = []
        scanned = 0
        skipped = 0
        failed: list[str] = []
        hosts_by_package: dict[tuple[str, str | None, str | None], list[str]] = defaultdict(list)
        for item in components:
            key = (
                item.component.purl or item.component.name,
                item.component.version,
                item.component.ecosystem,
            )
            if item.fqdn not in hosts_by_package[key]:
                hosts_by_package[key].append(item.fqdn)
        for item in targets:
            activity.heartbeat()
            argv = guarddog.scan_argv(item.component)
            if argv is None:
                skipped += 1
                continue
            # GuardDog is optional and scans the public registry: a package that is not
            # published there (internal or private) must not discard every other finding.
            try:
                result = await self.deps.tools.run_json(argv)
                findings, errors = guarddog.parse_scan(
                    _json_mapping(result, "guarddog"),
                    component=item.component,
                    hosts=hosts_by_package[
                        (
                            item.component.purl or item.component.name,
                            item.component.version,
                            item.component.ecosystem,
                        )
                    ],
                )
            except (AdapterError, ValueError) as exc:
                failed.append(f"{item.component.label}: {str(exc)[:160]}")
                continue
            observations.extend(findings)
            scanned += 1
            if errors:
                failed.append(f"{item.component.label}: {'; '.join(errors[:3])[:160]}")
        return scanned, {"count": skipped, "failed": failed, "observations": observations}

    async def _dependency_track(
        self, sboms: list[SbomDocument], cmdb: list[AssetRecord]
    ) -> tuple[list[Observation], str | None]:
        settings = self.deps.settings
        if not settings.dtrack_sync_enabled:
            return [], None
        api_key = settings.dtrack_api_key.get_secret_value() if settings.dtrack_api_key else ""
        client = dtrack.DependencyTrackClient(
            settings.dependency_track_url, api_key, self.deps.feeds_http
        )
        policies, policy_hash = license_policy.load(settings.license_policy_path)
        actions = await license_policy.apply(client, policies)
        unknown = [action.detail for action in actions if action.kind == "unknown_license"]
        if unknown:
            raise ValueError(
                "Dependency-Track does not recognize configured SPDX licenses: "
                + ", ".join(sorted(set(unknown)))
            )

        hosts_by_app: dict[str, list[str]] = defaultdict(list)
        for asset in cmdb:
            if asset.application and asset.fqdn not in hosts_by_app[asset.application]:
                hosts_by_app[asset.application].append(asset.fqdn)
        observations: list[Observation] = []
        for sbom in sboms:
            activity.heartbeat()
            token = await client.upload_bom(
                project=sbom.project_name,
                version=sbom.project_version or "unspecified",
                bom=sbom.content,
            )
            await client.wait_for(token)
            project = await client.project(sbom.project_name, sbom.project_version or "unspecified")
            hosts = sorted(hosts_by_app.get(sbom.project_name, []))
            observations.extend(
                dtrack.parse_findings(
                    await client.findings(project), hosts=hosts, project=project.name
                )
            )
            observations.extend(
                dtrack.parse_violations(
                    await client.violations(project), hosts=hosts, project=project.name
                )
            )
        return observations, policy_hash

    async def _classify(
        self,
        *,
        cmdb: list[AssetRecord],
        hosts: list[HostObservation],
        captures: list[CapturedResponse],
        traffic: list[TrafficEvent],
    ) -> list[env_classifier.EnvResult]:
        settings = self.deps.settings
        fqdn_list = sorted(
            {asset.fqdn for asset in cmdb}
            | {host.fqdn for host in hosts}
            | {capture.fqdn for capture in captures}
        )
        if not fqdn_list:
            return []
        edge = {
            host.fqdn: any(tag.lower().startswith(("cdn-", "waf-", "cloud-")) for tag in host.tags)
            for host in hosts
        }
        features = env_features.build_features(
            fqdn_list,
            hosts=hosts,
            captures=captures,
            cmdb=cmdb,
            traffic=traffic,
            runtime_hosts=frozenset(),
            edge=edge,
        )
        promoted = train_env.promoted_model(settings)
        text_model = (
            env_classifier.SetFitBackend(promoted)
            if promoted
            else env_classifier.GliClassBackend(settings.gliclass_model)
        )
        llm = self._llm_client()
        classifier = env_classifier.HybridEnvironmentClassifier(
            label_model=env_classifier.SnorkelBackend(),
            text_model=text_model,
            llm=llm,
        )
        return await classifier.classify(features)

    async def _api_auth(self, run_id: uuid.UUID) -> dict[str, list[str]]:
        auth: dict[str, list[str]] = defaultdict(list)
        async with self._session_factory()() as session:
            rows = await session.scalars(select(ApiSnapshot).where(ApiSnapshot.run_id == run_id))
            for row in rows:
                if row.auth_type and row.auth_type not in auth[row.asset_fqdn]:
                    auth[row.asset_fqdn].append(row.auth_type)
        return dict(auth)

    def _session_factory(self) -> async_sessionmaker[AsyncSession]:
        sessions = self.deps.sessions
        if sessions is None:
            raise ValueError("Phase 4 persistence requires a PostgreSQL session factory")
        return sessions

    async def _judge(
        self,
        findings: list[Finding],
        *,
        env_by_host: dict[str, str],
        cmdb_by_host: dict[str, AssetRecord],
        edge_by_host: dict[str, dict[str, Any]],
        api_auth: dict[str, list[str]],
    ) -> tuple[list[Finding], dict[str, tuple[Any, str | None]]]:
        settings = self.deps.settings
        llm = self._llm_client()
        cves = sorted(
            (finding for finding in findings if finding.kind.value == "CVE"),
            key=cve_judge.priority,
        )
        selected = set(f.dedup_key for f in cves[: settings.llm_judge_max_findings])
        applicability: dict[str, tuple[Any, str | None]] = {}
        augmented: list[Finding] = []
        for finding in findings:
            activity.heartbeat()
            if finding.dedup_key not in selected:
                augmented.append(finding)
                continue
            asset = cmdb_by_host.get(finding.asset_fqdn or "")
            outcome = await cve_judge.judge(
                llm,
                cve_judge.JudgeContext(
                    finding=finding,
                    environment=env_by_host.get(finding.asset_fqdn or "")
                    or (asset.environment.value if asset and asset.environment else None),
                    internet_facing=asset.internet_facing if asset else None,
                    edge=edge_by_host.get(finding.asset_fqdn or "", {}),
                    api_auth=api_auth.get(finding.asset_fqdn or "", []),
                ),
            )
            applicability[finding.dedup_key] = (
                outcome.applicability_probability,
                outcome.justification,
            )
            augmented.append(
                finding.model_copy(
                    update={
                        "details": {
                            **finding.details,
                            "ai_judge_status": outcome.status,
                            "ai_judge_model": outcome.model,
                        }
                    }
                )
            )
        return augmented, applicability

    async def _remediation(
        self, findings: list[Finding]
    ) -> dict[str, remediation_ml.RemediationDraft]:
        settings = self.deps.settings
        llm = self._llm_client()
        prioritized = sorted(findings, key=cve_judge.priority)
        llm_keys = {
            finding.dedup_key for finding in prioritized[: settings.llm_remediation_max_findings]
        }
        guidance: dict[str, remediation_ml.RemediationDraft] = {}
        for finding in findings:
            activity.heartbeat()
            guidance[finding.dedup_key] = (
                await remediation_ml.draft(llm, finding)
                if finding.dedup_key in llm_keys
                else remediation_ml.fallback(finding)
            )
        return guidance

    def _llm_client(self) -> PrivateLlmClient:
        settings = self.deps.settings
        return PrivateLlmClient(
            base_url=settings.llm_base_url,
            model=settings.llm_model,
            http=self.deps.feeds_http,
            api_key=settings.llm_api_key.get_secret_value() if settings.llm_api_key else None,
            timeout_seconds=settings.llm_timeout_seconds,
        )
