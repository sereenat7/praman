"""Phase 3 T2.2 activity: API inventory and shadow-API detection.

documented specs --(OpenAPI / wsdl-reader / graphql-core)--> documented OpenAPI per host
traffic feed    --(template + HAR)--> mitmproxy2swagger --> observed OpenAPI per host
openapi-diff documented observed --> new endpoints
semgrep route rules over source trees --> code routes (confidence + evidence)
classify (2xx + absent from every spec + openapi-diff agrees) --> SHADOW_API findings
"""

from __future__ import annotations

import json
from pathlib import Path

from temporalio import activity

from adapters.base import ApiProtocol, RawApiSpec, TrafficEvent
from adapters.registry import adapter_runtime
from app.config import REPO_ROOT
from intel import api_inventory as api
from intel.models import ApiOperation, ObservedOperation
from intel.tools import MITMPROXY2SWAGGER, OPENAPI_DIFF, SEMGREP, WSDL_READER, parse_json, workdir
from workers.discovery_runtime import DiscoveryDeps, activity_errors, heartbeating, run_uuid
from workers.discovery_types import RunRef, StepResult

SEMGREP_RULES = Path(__file__).resolve().parents[1] / "intel" / "semgrep" / "routes.yml"


class ApiActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    @activity.defn(name="discovery.inventory_apis")
    async def inventory_apis(self, run: RunRef) -> StepResult:
        deps = self.deps
        async with activity_errors():
            async with adapter_runtime(
                deps.settings, http=deps.feeds_http, runner=deps.tools.runner
            ) as feeds:
                specs = await feeds.api_specs.collect()
                traffic = await feeds.traffic_telemetry.collect()
                cmdb = await feeds.asset_inventory.collect()
            in_scope = [s for s in specs if _in_domains(s.asset_fqdn, run.request.domains)]
            events = [e for e in traffic if _in_domains(e.host, run.request.domains)]

            documented: list[ApiOperation] = []
            async with heartbeating():
                for spec in in_scope:
                    documented += await self._documented(spec)
                observed = api.aggregate_traffic(events, documented)
                hosts = sorted({o.operation.host for o in observed if o.success_hits})
                new_endpoints: dict[str, list[api.EndpointRef]] = {}
                for host in hosts:
                    new_endpoints[host] = await self._diff(host, documented, observed, events)
                code_routes = await self._code_routes()

            shadows = api.classify_shadow_apis(
                observed,
                documented,
                new_endpoints,
                code_routes,
                diff_reference={h: f"openapi-diff run {run.run_id[:8]}" for h in hosts},
            )
            items = api.build_inventory(
                in_scope,
                documented,
                observed,
                shadows,
                internet_facing_hosts=frozenset(a.fqdn for a in cmdb if a.internet_facing),
            )
            written = await deps.store.save_apis(run_uuid(run.run_id), items)
            return StepResult(
                step="inventory_apis",
                counts={
                    "api_snapshots": written,
                    "documented_apis": sum(1 for i in items if i.is_documented),
                    "documented_operations": len(documented),
                    "observed_operations": len(observed),
                    "shadow_apis": len(shadows),
                    "code_routes": len(code_routes),
                },
            )

    async def _documented(self, spec: RawApiSpec) -> list[ApiOperation]:
        if spec.protocol is ApiProtocol.REST:
            return api.openapi_operations(spec)
        if spec.protocol is ApiProtocol.GRAPHQL:
            return api.graphql_operations(spec)
        with workdir("praman-wsdl-") as tmp:
            path = tmp / "service.wsdl"
            path.write_bytes(spec.content)
            output = await self.deps.tools.run_json([WSDL_READER, str(path)])
        return api.wsdl_operations(spec, output or {})

    async def _diff(
        self,
        host: str,
        documented: list[ApiOperation],
        observed: list[ObservedOperation],
        events: list[TrafficEvent],
    ) -> list[api.EndpointRef]:
        with workdir("praman-diff-") as tmp:
            documented_path = tmp / "documented.json"
            documented_path.write_text(
                json.dumps(api.documented_openapi(host, documented)), encoding="utf-8"
            )
            har_path = tmp / "observed.har"
            har_path.write_text(json.dumps(api.build_har(events, host=host)), encoding="utf-8")
            observed_path = tmp / "observed.yaml"
            observed_path.write_text(api.mitmproxy2swagger_seed(host, observed), encoding="utf-8")
            await self.deps.tools.run(
                [MITMPROXY2SWAGGER, "-i", str(har_path), "-o", str(observed_path),
                 "-p", f"https://{host}", "-f", "har"],
            )  # fmt: skip
            report_path = tmp / "diff.json"
            await self.deps.tools.run(
                [OPENAPI_DIFF, str(documented_path), str(observed_path), "--json", str(report_path)]
            )
            report = parse_json(report_path.read_bytes(), tool=OPENAPI_DIFF) or {}
        return api.parse_openapi_diff(report)

    async def _code_routes(self) -> list[api.CodeRoute]:
        settings = self.deps.settings
        roots = []
        for raw in (p.strip() for p in settings.code_route_sources.split(",")):
            if not raw:
                continue
            path = Path(raw)
            path = path if path.is_absolute() else (settings.sim_root or REPO_ROOT) / path
            if path.exists():
                roots.append(str(path))
        if not roots:
            return []
        report = await self.deps.tools.run_json(
            [SEMGREP, "scan", "--config", str(SEMGREP_RULES), "--json", "--metrics=off",
             "--disable-version-check", "--quiet", *roots],
            ok_returncodes=frozenset({0, 1}),
        )  # fmt: skip
        return api.parse_semgrep_routes(report or {})


def _in_domains(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)
