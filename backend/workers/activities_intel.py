"""Temporal activities for Phase 5 threat, leak and vendor advisory collection."""

from __future__ import annotations

from temporalio import activity

from adapters.intelligence import ThirdPartyIntelAdapters
from adapters.registry import adapter_runtime
from db.intelligence_repo import IntelligenceRepository
from workers.discovery_runtime import (
    DiscoveryDeps,
    activity_errors,
    heartbeating,
    run_uuid,
)
from workers.discovery_types import RunRef, StepResult


class ThirdPartyIntelActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    @activity.defn(name="intelligence.collect")
    async def collect(self, run: RunRef) -> StepResult:
        deps = self.deps
        async with activity_errors(), heartbeating():
            async with adapter_runtime(
                deps.settings, http=deps.feeds_http, runner=deps.tools.runner
            ) as adapters:
                assets = await adapters.asset_inventory.collect()
            terms = ["au.bank.in"]
            for asset in assets:
                terms.extend(
                    value for value in (asset.fqdn, asset.application, asset.business_unit) if value
                )
            collector = ThirdPartyIntelAdapters(
                settings=deps.settings,
                http=deps.feeds_http,
                runner=deps.tools.runner,
                gate=deps.gate,
                audit=deps.audit,
                now=deps.now(),
            )
            collection = await collector.collect(tuple(dict.fromkeys(terms)))
            if deps.sessions is None:
                raise RuntimeError("intelligence persistence requires a PostgreSQL session factory")
            persisted = await IntelligenceRepository(deps.sessions).persist(
                run_uuid(run.run_id), collection
            )
            await deps.store.save_vendor_intel_graph(
                run_uuid(run.run_id), collection.vendors, collection.advisories
            )
            return StepResult(
                step="intelligence",
                counts={
                    "threat_leads": persisted["leads"],
                    "vendor_advisories": persisted["advisories"],
                    "vendors": persisted["vendors"],
                },
                notes=(f"duplicate_rate={persisted['duplicate_rate']}",),
            )
