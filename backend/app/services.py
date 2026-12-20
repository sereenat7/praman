"""Write-side services behind the analyst actions: audit, rescoring, scan start, graph view."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from app.auth import Principal
from app.state import AppState
from db.models import AuditLog
from db.risk_repo import RiskRepository, prod_assets
from risk.bia import EMPTY_BIA, Bia
from risk.scoring import ScoreRecord, ScoringContext, graph_from_links, score_findings


async def audit(
    state: AppState,
    principal: Principal,
    action: str,
    resource: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Append an RBI audit row for an API action (its own transaction)."""
    async with state.sessions() as session, session.begin():
        session.add(
            AuditLog(
                actor=principal.subject,
                role=principal.role_label,
                action=action,
                resource=resource,
                policy_enforced=True,
                details=details or {},
            )
        )


async def rescore_finding(state: AppState, ref: str) -> ScoreRecord | None:
    """Score one finding again with the current VEX state and append the new record."""
    repo = RiskRepository(state.sessions)
    run_id = await repo.latest_run_id()
    if run_id is None:
        return None
    data = await repo.load_scoring_data(run_id)
    finding = next((f for f in data.findings if f.ref == ref), None)
    if finding is None:
        return None
    bia: Bia = await repo.load_bia(run_id) or EMPTY_BIA
    known = set(data.assets)
    links = [lk for lk in bia.trust_links if lk.src in known and lk.dst in known]
    ctx = ScoringContext(
        rules=state.rules,
        bia=Bia(version=bia.version, assets=bia.assets, trust_links=tuple(links)),
        graph=graph_from_links(data.assets, links, data.internet_facing),
        internet_facing=data.internet_facing,
        prod_assets=prod_assets(data, Decimal(state.rules.prod_membership.low_confidence_floor)),
    )
    record = score_findings(ctx, [finding])[0]
    await repo.persist_scores(run_id, [record], force=True)
    return record
