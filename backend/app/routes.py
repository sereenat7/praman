"""``/api/v1`` (Architecture section 4). Every route needs a valid bearer token (``401``);
write actions need ``admin`` or ``analyst`` and the audit export needs ``admin`` or
``auditor`` (``403`` otherwise). Every analyst action is audited."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select

from app import queries
from app.auth import ANY_ROLE, AUDIT_READERS, WRITERS, Principal
from app.graph_view import build_graph, path_steps
from app.schemas import (
    Ack,
    AdvisoryTransition,
    EnvFeedbackRequest,
    FindingDetail,
    LeadDecision,
    Page,
    ScanRequest,
    ScanStarted,
    StatusRequest,
    VexRequest,
)
from app.services import audit, rescore_finding
from app.state import AppState
from db.evaluation_repo import latest_report
from db.intelligence_repo import IntelligenceRepository
from db.models import EnvFeedback, FindingStatusEvent, VexEvent
from db.risk_repo import RiskRepository
from intel.third_party import AdvisoryStatus, LeadStatus
from ml import path_narrator
from ml.llm_client import PrivateLlmClient
from risk.scoring import PathStep
from workers.discovery_types import DiscoveryRequest
from workers.policy_gate import PolicyViolationError, Tool

router = APIRouter(prefix="/api/v1")

Reader = Annotated[Principal, Depends(ANY_ROLE)]
Writer = Annotated[Principal, Depends(WRITERS)]
AuditReader = Annotated[Principal, Depends(AUDIT_READERS)]


def state_of(request: Request) -> AppState:
    state: AppState = request.app.state.praman
    return state


State = Annotated[AppState, Depends(state_of)]


async def _run(state: AppState) -> Any:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no completed scan run yet")
    return run


@router.get("/health")
async def health(state: State, _: Reader) -> dict[str, Any]:
    checks: dict[str, str] = {}
    try:
        async with state.sessions() as session:
            await session.execute(select(1))
        checks["postgres"] = "ok"
    except Exception as exc:
        checks["postgres"] = f"unavailable: {type(exc).__name__}"
    try:
        await state.graph.ensure_schema()
        checks["neo4j"] = "ok"
    except Exception as exc:
        checks["neo4j"] = f"unavailable: {type(exc).__name__}"
    s = state.settings
    sources = {
        "asset_inventory": s.asset_inventory_source,
        "api_specs": s.api_spec_source,
        "traffic_telemetry": s.traffic_telemetry_source,
        "sbom": s.sbom_source,
        "cloud_inventory": s.cloud_inventory_source,
        "bia": s.bia_source,
        "threat_intel": s.threat_intel_source,
    }
    return {
        "status": "ok" if all(v == "ok" for v in checks.values()) else "degraded",
        "mode": s.platform_mode,
        "passive_only": s.passive_only,
        "target_scope": ", ".join(
            d for scope in state.gate.policy.scopes if scope.passive_only for d in scope.domains
        )
        or "none",
        "policy_hash": state.gate.policy_hash,
        "checks": checks,
        "feeds": {k: ("A" if v.startswith("sim_") else "B") for k, v in sources.items()},
        "rules_version": state.rules.version,
        "time": datetime.now(UTC),
    }


@router.post("/scans/trigger", response_model=ScanStarted)
async def trigger_scan(body: ScanRequest, state: State, who: Writer) -> ScanStarted:
    domains = [d.strip().lower() for d in body.domains]
    try:
        for domain in domains:
            state.gate.resolve_scope(domain, tool=Tool.BBOT)
    except PolicyViolationError as exc:
        await audit(state, who, "api.scan.denied", ",".join(domains), {"reason": exc.message})
        raise HTTPException(status.HTTP_403_FORBIDDEN, exc.message) from exc
    request = DiscoveryRequest(
        domains=tuple(domains),
        mode=state.settings.platform_mode,
        passive_sources=body.passive_sources,
        lab_hosts_from_cmdb=body.lab_hosts_from_cmdb,
        actor=who.subject,
        role=who.role_label,
    )
    ref = await state.scans.start(request)
    await audit(state, who, "api.scan.trigger", ",".join(domains), {"workflow": ref})
    return ScanStarted(workflow_ref=ref, domains=domains, mode=request.mode)


@router.get("/dashboard/executive")
async def executive(state: State, _: Reader) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no completed scan run yet")
        return await queries.dashboard(session, run)


@router.get("/inventories/{inventory}", response_model=Page)
async def inventory(
    inventory: str,
    state: State,
    _: Reader,
    q: str | None = None,
    environment: str | None = None,
    tier: str | None = None,
    kind: str | None = None,
    kev_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    format: Annotated[str, Query(pattern="^(json|csv)$")] = "json",
) -> Any:
    if inventory not in queries.INVENTORY_TYPES:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown inventory '{inventory}'")
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no completed scan run yet")
        want_all = format == "csv"
        columns, total, rows = await queries.inventory_page(
            session,
            run,
            inventory,
            q=q,
            environment=environment,
            tier=tier,
            finding_kind=kind,
            kev_only=kev_only,
            limit=10_000 if want_all else limit,
            offset=0 if want_all else offset,
        )
    if format == "csv":
        return Response(
            queries.to_csv(columns, rows),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{inventory}.csv"'},
        )
    return Page(type=inventory, total=total, limit=limit, offset=offset, columns=columns, rows=rows)


@router.get("/findings/{finding_ref:path}", response_model=FindingDetail)
async def finding(finding_ref: str, state: State, _: Reader) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        detail = None if run is None else await queries.finding_detail(session, run, finding_ref)
    if detail is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return detail


@router.post("/findings/{finding_ref:path}/vex", response_model=Ack)
async def accept_vex(finding_ref: str, body: VexRequest, state: State, who: Writer) -> Ack:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        row = None if run is None else await queries.finding_by_ref(session, run.id, finding_ref)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    async with state.sessions() as session, session.begin():
        session.add(
            VexEvent(
                dedup_key=finding_ref,
                state=body.state,
                justification=body.justification,
                actor=who.subject,
            )
        )
    record = await rescore_finding(state, finding_ref)
    await audit(
        state, who, "api.vex.accept", finding_ref,
        {"state": body.state, "justification": body.justification},
    )  # fmt: skip
    shown = (
        "unscored" if record is None else f"{record.status.value}, shown risk {record.shown_risk}"
    )
    return Ack(detail=f"VEX '{body.state}' recorded by {who.subject}; finding now {shown}")


@router.post("/findings/{finding_ref:path}/status", response_model=Ack)
async def finding_status(finding_ref: str, body: StatusRequest, state: State, who: Writer) -> Ack:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        row = None if run is None else await queries.finding_by_ref(session, run.id, finding_ref)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    async with state.sessions() as session, session.begin():
        session.add(
            FindingStatusEvent(
                dedup_key=finding_ref, status=body.status, actor=who.subject, note=body.note
            )
        )
    await audit(state, who, "api.finding.status", finding_ref, {"status": body.status})
    return Ack(detail=f"remediation status set to {body.status}")


@router.get("/leads")
async def leads(state: State, _: Reader) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        rows = [] if run is None else await queries.lead_rows(session, run)
    return {"leads": rows, "count": len(rows)}


@router.post("/leads/{lead_ref:path}/status", response_model=Ack)
async def lead_status(lead_ref: str, body: LeadDecision, state: State, who: Writer) -> Ack:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        lead_id = None if run is None else await queries.lead_id_for(session, run, lead_ref)
    if lead_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "lead not found")
    try:
        await IntelligenceRepository(state.sessions).decide_lead(
            lead_id, LeadStatus(body.status), actor=who.subject, note=body.note
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    await audit(state, who, "api.lead.status", lead_ref, {"status": body.status})
    return Ack(detail=f"lead marked {body.status}")


@router.get("/vendors/advisories")
async def advisories(state: State, _: Reader) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        rows = [] if run is None else await queries.advisory_rows(session, run)
    return {"advisories": rows, "count": len(rows)}


@router.post("/vendors/advisories/{advisory_ref:path}/status", response_model=Ack)
async def advisory_status(
    advisory_ref: str, body: AdvisoryTransition, state: State, who: Writer
) -> Ack:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        adv_id = None if run is None else await queries.advisory_id_for(session, run, advisory_ref)
    if adv_id is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "advisory not found")
    try:
        await IntelligenceRepository(state.sessions).transition_advisory(
            adv_id, AdvisoryStatus(body.status), actor=who.subject, note=body.note
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    await audit(state, who, "api.advisory.status", advisory_ref, {"status": body.status})
    return Ack(detail=f"advisory moved to {body.status}")


def _llm(state: AppState) -> PrivateLlmClient | None:
    s = state.settings
    try:
        return PrivateLlmClient(
            base_url=s.llm_base_url,
            model=s.llm_model,
            http=state.http,
            api_key=s.llm_api_key.get_secret_value() if s.llm_api_key else None,
            timeout_seconds=20.0,
        )
    except ValueError:
        return None


@router.get("/graph/attack-paths")
async def attack_paths(
    state: State,
    _: Reader,
    target: str | None = None,
    environment: str | None = None,
    kev_only: bool = False,
    limit: Annotated[int, Query(ge=1, le=20000)] = 5000,
) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.latest_run(session)
        scores = {} if run is None else await RiskRepository.latest_scores(session, run.id)
        kev = set()
        if run is not None:
            from db.models import Finding

            kev = {
                i
                for (i,) in (
                    await session.execute(
                        select(Finding.identifier).where(Finding.run_id == run.id, Finding.in_kev)
                    )
                ).all()
            }
    asset_risk: dict[str, int] = {}
    cve_tier: dict[str, str] = {}
    order = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
    for s in scores.values():
        if s.status == "Open" and s.asset_name:
            asset_risk[s.asset_name] = max(asset_risk.get(s.asset_name, 0), s.shown_risk)
        if s.status == "Open" and s.tier and s.kind == "CVE":
            best = cve_tier.get(s.identifier)
            if best is None or order[s.tier] < order[best]:
                cve_tier[s.identifier] = s.tier
    rows = await state.graph.read_graph(limit=limit)
    graph = build_graph(
        rows,
        asset_risk=asset_risk,
        cve_tier=cve_tier,
        environment=environment,
        kev_only=kev_only,
        kev_cves=frozenset(kev),
    )
    result: dict[str, Any] = {"nodes": graph["nodes"], "edges": graph["edges"], "path": None}
    if target:
        label, sep, value = target.partition(":")
        if not sep:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "target must be Label:name")
        try:
            raw = await state.graph.attack_path(label, value)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
        if raw is not None:
            steps = path_steps(raw)
            narration = await path_narrator.narrate(
                _llm(state),
                steps[0]["src"] if steps else value,
                [
                    PathStep(
                        src=x["src"], dst=x["dst"], kind=x["kind"],
                        confidence=_dec(x["confidence"]), evidence=x["evidence"],
                    )
                    for x in steps
                ],
            )  # fmt: skip
            result["path"] = {
                "node_ids": [steps[0]["src_id"], *[x["dst_id"] for x in steps]] if steps else [],
                "steps": steps,
                "narrative": {
                    "summary": narration.summary,
                    "steps": list(narration.steps),
                    "generated_by": narration.generated_by,
                    "model": narration.model,
                },
            }
    return result


def _dec(value: str) -> Any:
    from decimal import Decimal, InvalidOperation

    try:
        return Decimal(value)
    except InvalidOperation:
        return Decimal(1)


@router.post("/classifiers/env/feedback", response_model=Ack)
async def env_feedback(body: EnvFeedbackRequest, state: State, who: Writer) -> Ack:
    async with state.sessions() as session, session.begin():
        session.add(
            EnvFeedback(
                asset_fqdn=body.fqdn.strip().lower(),
                environment=body.environment,
                verified_by=who.subject,
                features={},
            )
        )
    await audit(
        state, who, "api.env.feedback", body.fqdn.lower(), {"environment": body.environment}
    )
    return Ack(detail=f"label {body.environment} stored for {body.fqdn.lower()}")


@router.get("/diffs/{run_ref}")
async def diffs(run_ref: str, state: State, _: Reader) -> dict[str, Any]:
    async with state.sessions() as session:
        run = await queries.resolve_run(session, run_ref)
        if run is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "run not found")
        changes = await queries.diffs_for(session, run)
    return {"run": queries.run_ref(run), "changes": changes, "count": len(changes)}


@router.get("/evaluation/latest")
async def evaluation(state: State, _: Reader) -> dict[str, Any]:
    report = await latest_report(state.sessions)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no evaluation has been run yet")
    return report


@router.get("/audit/logs")
async def audit_logs(
    state: State,
    who: AuditReader,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    format: Annotated[str, Query(pattern="^(json|csv)$")] = "json",
) -> Any:
    async with state.sessions() as session:
        total, rows = await queries.audit_page(session, limit=limit, offset=offset)
    await audit(state, who, "api.audit.export", "audit_logs", {"format": format, "rows": len(rows)})
    if format == "csv":
        cols = ["at", "actor", "role", "action", "resource", "policy_enforced"]
        return Response(
            queries.to_csv(cols, rows),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="audit_logs.csv"'},
        )
    return {"total": total, "limit": limit, "offset": offset, "logs": rows}
