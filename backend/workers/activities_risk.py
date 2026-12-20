"""Temporal activities for Phase 6: SSVC + Expected Risk scoring, then snapshot diff + webhooks."""

from __future__ import annotations

from decimal import Decimal

from temporalio import activity
from temporalio.exceptions import ApplicationError

from db.risk_repo import RiskRepository, prod_assets
from risk.bia import EMPTY_BIA, Bia
from risk.bia_source import BiaSourceError, load_bia
from risk.rules import RulesError, load_rules
from risk.scoring import ScoringContext, graph_from_links, score_findings, tier_distribution
from snapshots.diff import count_by_type, diff_snapshots, unreliable_entities
from snapshots.webhook import WebhookTarget, build_payload, dispatch
from workers.discovery_runtime import (
    SYSTEM_ACTOR,
    DiscoveryDeps,
    activity_errors,
    run_uuid,
)
from workers.discovery_types import DiffRequest, RunRef, StepResult


class RiskActivities:
    def __init__(self, deps: DiscoveryDeps) -> None:
        self.deps = deps

    def _repo(self) -> RiskRepository:
        if self.deps.sessions is None:
            raise RuntimeError("risk persistence requires a PostgreSQL session factory")
        return RiskRepository(self.deps.sessions)

    @activity.defn(name="risk.score")
    async def score(self, run: RunRef) -> StepResult:
        deps = self.deps
        settings = deps.settings
        async with activity_errors():
            try:
                rules = load_rules(settings.risk_rules_path)
            except RulesError as exc:
                # A broken rules file cannot be fixed by retrying.
                raise ApplicationError(str(exc), type="RulesError", non_retryable=True) from exc
            notes: list[str] = [f"rules={rules.version}"]
            try:
                bia = await load_bia(
                    settings.bia_source,
                    sim_root=settings.sim_root,
                    http=deps.feeds_http,
                    gate=deps.gate,
                    audit=deps.audit,
                    allowed_hosts=[
                        h.strip() for h in settings.intel_source_allowlist.split(",") if h.strip()
                    ],
                    actor=SYSTEM_ACTOR,
                    role="system",
                )
            except BiaSourceError as exc:
                bia = EMPTY_BIA
                notes.append(f"bia_unavailable: {exc}")
            repo = self._repo()
            run_id = run_uuid(run.run_id)
            data = await repo.load_scoring_data(run_id)
            await repo.persist_bia(run_id, bia)
            known = set(data.assets)
            links = [lk for lk in bia.trust_links if lk.src in known and lk.dst in known]
            await deps.store.save_trust_links(run_id, links)
            ctx = ScoringContext(
                rules=rules,
                bia=Bia(version=bia.version, assets=bia.assets, trust_links=tuple(links)),
                graph=graph_from_links(data.assets, links, data.internet_facing),
                internet_facing=data.internet_facing,
                prod_assets=prod_assets(data, rules.prod_membership.low_confidence_floor),
            )
            records = score_findings(ctx, data.findings)
            persisted = await repo.persist_scores(run_id, records)
            distribution = tier_distribution(records)
            return StepResult(
                step="risk_scoring",
                counts={
                    "scored": len(records),
                    "persisted": persisted,
                    "prod_assets": len(ctx.prod_assets),
                    "trust_links": len(links),
                    **{f"tier_{name}": count for name, count in distribution.items()},
                },
                notes=tuple(notes),
            )

    @activity.defn(name="snapshots.diff")
    async def diff(self, request: DiffRequest) -> StepResult:
        deps = self.deps
        settings = deps.settings
        async with activity_errors():
            repo = self._repo()
            rules = load_rules(settings.risk_rules_path)
            current = run_uuid(request.run.run_id)
            previous = await repo.previous_run(current)
            if previous is None:
                return StepResult(
                    step="snapshot_diff",
                    counts={"changes": 0},
                    notes=("no previous run: baseline",),
                )
            records = diff_snapshots(
                await repo.snapshot(previous),
                await repo.snapshot(current),
                raw_r_change=Decimal(rules.trend.raw_r_change),
                skip=unreliable_entities(request.failed_steps),
            )
            stored = await repo.persist_diffs(previous, current, records)
            targets = [WebhookTarget("siem", settings.siem_webhook_url)]
            if settings.jira_webhook_url:
                targets.append(WebhookTarget("jira", settings.jira_webhook_url))
            if settings.servicenow_webhook_url:
                targets.append(WebhookTarget("servicenow", settings.servicenow_webhook_url))
            label = await repo.run_label(current)
            now = deps.now()
            payloads = {
                t.kind: build_payload(t.kind, run_label=label, records=records, generated_at=now)
                for t in targets
            }
            results = []
            if records and stored:
                results = await dispatch(
                    targets,
                    payloads,
                    http=deps.feeds_http,
                    gate=deps.gate,
                    audit=deps.audit,
                    lab_hosts=[h for h in settings.webhook_lab_hosts.split(",") if h.strip()],
                    actor=SYSTEM_ACTOR,
                    role="system",
                )
                for result in results:
                    await repo.record_webhook(current, "snapshot_diff", result)
            counts = count_by_type(records)
            return StepResult(
                step="snapshot_diff",
                counts={
                    "changes": len(records),
                    "stored": stored,
                    "webhooks_sent": sum(1 for r in results if r.status == "SENT"),
                    "webhooks_failed": sum(1 for r in results if r.status != "SENT"),
                    **{
                        f"{kind}_{change.lower()}": n
                        for kind, bucket in counts.items()
                        for change, n in bucket.items()
                        if n
                    },
                },
                notes=(
                    *(f"webhook {r.kind} -> {r.status}" for r in results),
                    *(f"left out of the diff: {s} failed" for s in request.failed_steps),
                ),
            )
