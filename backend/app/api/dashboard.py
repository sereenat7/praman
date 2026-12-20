"""Executive dashboard backed by PostgreSQL records."""

from collections import Counter
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select

from app.auth import CurrentUser, get_current_user
from db.models import (
    ApiSnapshot,
    AssetSnapshot,
    CveFinding,
    ScanRun,
    ScanStatus,
    SnapshotDiff,
)

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def run_label(run: ScanRun) -> str:
    return f"RUN-{str(run.id)[:8].upper()}"


def risk_band(score: float) -> str:
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


@router.get("/executive")
async def executive_dashboard(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    sessions = request.app.state.session_factory

    async with sessions() as session:
        runs_result = await session.execute(
            select(ScanRun)
            .where(ScanRun.status == ScanStatus.COMPLETED.value)
            .order_by(ScanRun.completed_at.desc())
            .limit(6)
        )
        runs = list(runs_result.scalars().all())

        if not runs:
            return {
                "runLabel": "No completed scans",
                "completedAt": "",
                "targetScope": "",
                "mode": "A",
                "compositeRiskScore": 0,
                "riskDelta": 0,
                "kpis": {
                    "totalAssets": 0,
                    "shadowAssets": 0,
                    "totalApis": 0,
                    "shadowApis": 0,
                    "kevFindings": 0,
                    "highEpssFindings": 0,
                    "thirdParties": 0,
                    "suppressedFalsePositives": 0,
                },
                "riskTrend": [],
                "envBreakdown": [],
                "riskBands": [
                    {"band": "CRITICAL", "label": "Immediate (90–100)", "count": 0},
                    {"band": "HIGH", "label": "Out-of-Cycle (70–89)", "count": 0},
                    {"band": "MEDIUM", "label": "Scheduled (40–69)", "count": 0},
                    {"band": "LOW", "label": "Defer (1–39)", "count": 0},
                ],
                "topAttackPaths": [],
                "recentDiffs": [],
            }

        latest = runs[0]
        latest_id = latest.id

        assets_result = await session.execute(
            select(AssetSnapshot).where(AssetSnapshot.run_id == latest_id)
        )
        assets = list(assets_result.scalars().all())

        apis_result = await session.execute(
            select(ApiSnapshot).where(ApiSnapshot.run_id == latest_id)
        )
        apis = list(apis_result.scalars().all())

        cves_result = await session.execute(
            select(CveFinding).where(CveFinding.run_id == latest_id)
        )
        cves = list(cves_result.scalars().all())

        scores = [
            float(asset.risk_score)
            for asset in assets
            if asset.risk_score is not None
        ]
        composite = round(sum(scores) / len(scores), 2) if scores else 0

        previous_score = 0
        if len(runs) > 1:
            previous_assets_result = await session.execute(
                select(AssetSnapshot).where(AssetSnapshot.run_id == runs[1].id)
            )
            previous_assets = list(previous_assets_result.scalars().all())
            previous_scores = [
                float(asset.risk_score)
                for asset in previous_assets
                if asset.risk_score is not None
            ]
            if previous_scores:
                previous_score = sum(previous_scores) / len(previous_scores)

        env_counts = Counter()
        for asset in assets:
            environment = (asset.environment or "").strip().lower()
            env_map = {
                "prod": "Prod",
                "production": "Prod",
                "uat": "UAT",
                "qa": "QA",
                "dev": "Dev",
                "test": "Test",
                "sandbox": "Sandbox",
            }
            env_counts[env_map.get(environment, "Unclassified (Low Confidence)")] += 1

        band_counts = Counter(
            risk_band(float(asset.risk_score))
            for asset in assets
            if asset.risk_score is not None and asset.risk_score > 0
        )

        risk_trend = []
        for run in reversed(runs):
            run_assets_result = await session.execute(
                select(AssetSnapshot).where(AssetSnapshot.run_id == run.id)
            )
            run_assets = list(run_assets_result.scalars().all())

            run_scores = [
                float(a.risk_score)
                for a in run_assets
                if a.risk_score is not None
            ]

            kev_result = await session.execute(
                select(func.count())
                .select_from(CveFinding)
                .where(
                    CveFinding.run_id == run.id,
                    CveFinding.in_kev.is_(True),
                )
            )

            risk_trend.append({
                "runLabel": run_label(run),
                "timestamp": (
                    run.completed_at.isoformat()
                    if run.completed_at else ""
                ),
                "compositeRisk": (
                    round(sum(run_scores) / len(run_scores), 2)
                    if run_scores else 0
                ),
                "kevCount": int(kev_result.scalar_one()),
                "shadowCount": sum(1 for a in run_assets if a.is_shadow),
            })

        diffs_result = await session.execute(
            select(SnapshotDiff)
            .where(SnapshotDiff.curr_run_id == latest_id)
            .order_by(SnapshotDiff.created_at.desc())
            .limit(10)
        )
        diffs = list(diffs_result.scalars().all())

        recent_diffs = []
        for diff in diffs:
            details = diff.summary or {}
            entity_type = str(diff.entity_type).lower()

            recent_diffs.append({
                "runLabel": run_label(latest),
                "prevRunLabel": (
                    f"RUN-{str(diff.prev_run_id)[:8].upper()}"
                    if diff.prev_run_id else "Initial"
                ),
                "entityType": {
                    "asset": "Asset",
                    "api": "API",
                    "vulnerability": "Vulnerability",
                    "thirdparty": "ThirdParty",
                    "third_party": "ThirdParty",
                    "infrastructure": "Infrastructure",
                }.get(entity_type, "Asset"),
                "changeType": str(diff.change_type),
                "entityName": str(
                    details.get("name")
                    or details.get("fqdn")
                    or details.get("entity_name")
                    or "Unspecified entity"
                ),
                "detail": str(
                    details.get("detail")
                    or details.get("description")
                    or "Snapshot change recorded"
                ),
                "webhookStatus": "Pending",
                "createdAt": diff.created_at.isoformat(),
            })

        return {
            "runLabel": run_label(latest),
            "completedAt": (
                latest.completed_at.isoformat()
                if latest.completed_at else ""
            ),
            "targetScope": latest.target_scope,
            "mode": str(latest.mode),
            "compositeRiskScore": composite,
            "riskDelta": round(composite - previous_score, 2),
            "kpis": {
                "totalAssets": len(assets),
                "shadowAssets": sum(1 for a in assets if a.is_shadow),
                "totalApis": len(apis),
                "shadowApis": sum(1 for a in apis if a.is_shadow),
                "kevFindings": sum(1 for c in cves if c.in_kev),
                "highEpssFindings": 0,
                "thirdParties": 0,
                "suppressedFalsePositives": 0,
            },
            "riskTrend": risk_trend,
            "envBreakdown": [
                {"environment": name, "count": count}
                for name, count in env_counts.items()
            ],
            "riskBands": [
                {"band": "CRITICAL", "label": "Immediate (90–100)",
                 "count": band_counts["CRITICAL"]},
                {"band": "HIGH", "label": "Out-of-Cycle (70–89)",
                 "count": band_counts["HIGH"]},
                {"band": "MEDIUM", "label": "Scheduled (40–69)",
                 "count": band_counts["MEDIUM"]},
                {"band": "LOW", "label": "Defer (1–39)",
                 "count": band_counts["LOW"]},
            ],
            "topAttackPaths": [],
            "recentDiffs": recent_diffs,
        }
