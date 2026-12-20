"""Asset inventory endpoints backed by PostgreSQL."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from app.auth import CurrentUser, get_current_user
from db.models import AssetSnapshot, ApiSnapshot, CveFinding, ScanRun, ScanStatus

router = APIRouter(prefix="/inventories", tags=["inventories"])


@router.get("/assets")
async def get_assets(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
) -> list[dict]:
    sessions = request.app.state.session_factory

    async with sessions() as session:
        run_result = await session.execute(
            select(ScanRun)
            .where(ScanRun.status == ScanStatus.COMPLETED.value)
            .order_by(ScanRun.completed_at.desc())
            .limit(1)
        )
        latest_run = run_result.scalars().first()

        if latest_run is None:
            return []

        result = await session.execute(
            select(AssetSnapshot)
            .where(AssetSnapshot.run_id == latest_run.id)
            .order_by(AssetSnapshot.fqdn)
        )

        assets = result.scalars().all()

        response = []

        for asset in assets:
            raw_evidence = asset.evidence or {}

            evidence = {
                "summary": raw_evidence.get("summary", "Asset snapshot evidence"),
                "sourceLayer": raw_evidence.get("sourceLayer", "Asset Discovery"),
                "confidence": float(raw_evidence.get("confidence", asset.attribution_confidence or 0)),
                "artifactType": raw_evidence.get("artifactType", "DNS / TLS"),
                "rawArtifact": raw_evidence.get("rawArtifact", raw_evidence),
                "aiJustification": raw_evidence.get("aiJustification"),
            }

            response.append({
                "fqdn": asset.fqdn,
                "ip": asset.ip,
                "asn": asset.asn,
                "environment": str(asset.environment),
                "envConfidence": float(asset.env_confidence or 0),
                "envTier": str(asset.env_tier or "Fallback"),
                "isShadow": bool(asset.is_shadow),
                "internetFacing": bool(asset.internet_facing),
                "attributionSource": asset.attribution_source,
                "riskScore": float(asset.risk_score or 0),
                "businessUnit": "Unassigned",
                "evidence": evidence,
            })

        return response



async def get_latest_rows(request, model):
    async with request.app.state.session_factory() as session:
        run_result = await session.execute(
            select(ScanRun)
            .where(ScanRun.status == ScanStatus.COMPLETED.value)
            .order_by(ScanRun.completed_at.desc())
            .limit(1)
        )
        run = run_result.scalars().first()
        if run is None:
            return []
        result = await session.execute(
            select(model).where(model.run_id == run.id)
        )
        return list(result.scalars().all())


def make_evidence(raw):
    raw = raw or {}
    return {
        "summary": raw.get("summary", "Database snapshot"),
        "sourceLayer": raw.get("sourceLayer", "PostgreSQL"),
        "confidence": float(raw.get("confidence", 0)),
        "artifactType": raw.get("artifactType", "DNS / TLS"),
        "rawArtifact": raw.get("rawArtifact", raw),
    }


@router.get("/apis")
async def get_apis(request: Request, user: CurrentUser = Depends(get_current_user)):
    rows = await get_latest_rows(request, ApiSnapshot)
    return [{
        "name": a.name or a.base_path,
        "assetFqdn": a.asset_fqdn,
        "protocol": getattr(a.protocol, "value", a.protocol),
        "basePath": a.base_path,
        "version": a.version,
        "authType": a.auth_type or "Unknown",
        "exposure": getattr(a.exposure, "value", a.exposure or "Internal"),
        "isDocumented": bool(a.is_documented),
        "isShadow": bool(a.is_shadow),
        "specDiffSummary": str(a.spec_diff) if a.spec_diff else None,
        "evidence": make_evidence(a.evidence),
    } for a in rows]


@router.get("/infra")
async def get_infra(request: Request, user: CurrentUser = Depends(get_current_user)):
    rows = await get_latest_rows(request, AssetSnapshot)
    output = []
    for a in rows:
        infra = a.infra or {}
        dns = infra.get("dnsSecurity") or {}
        output.append({
            "assetFqdn": a.fqdn,
            "ip": a.ip or "",
            "asn": a.asn or "",
            "cloudProvider": infra.get("cloudProvider", "Unknown"),
            "cdnProvider": infra.get("cdnProvider"),
            "wafProvider": infra.get("wafProvider"),
            "tlsSummary": infra.get("tlsSummary", "Not available"),
            "dnsSecurity": {
                "spf": bool(dns.get("spf")),
                "dmarc": bool(dns.get("dmarc")),
                "bimi": bool(dns.get("bimi")),
                "tlsRpt": bool(dns.get("tlsRpt")),
            },
            "techStack": infra.get("techStack", []),
            "evidence": make_evidence(a.evidence),
        })
    return output


@router.get("/vulns")
async def get_vulns(request: Request, user: CurrentUser = Depends(get_current_user)):
    rows = await get_latest_rows(request, CveFinding)
    output = []
    for c in rows:
        score = float(c.risk_score or 0)
        verdict = getattr(c.ai_verdict, "value", c.ai_verdict) or "Needs Human Review"
        if verdict not in {"Applicable", "Mitigated by WAF/Gate", "Needs Human Review", "Not Affected"}:
            verdict = "Needs Human Review"
        vex = getattr(c.vex_status, "value", c.vex_status) or "under_investigation"
        if vex not in {"affected", "under_investigation", "not_affected", "fixed"}:
            vex = "under_investigation"
        output.append({
            "cveId": c.cve_id,
            "product": c.product or "Unknown",
            "version": c.version or "Unknown",
            "assetFqdn": "",
            "cvss": float(c.cvss or 0),
            "epss": float(c.epss or 0),
            "inKev": bool(c.in_kev),
            "applicable": c.applicable,
            "aiVerdict": verdict,
            "vexStatus": vex,
            "ssvcCategory": "Immediate" if score >= 90 else "Out-of-Cycle" if score >= 70 else "Scheduled" if score >= 40 else "Defer",
            "riskScore": score,
            "evidence": make_evidence({}),
        })
    return output


@router.get("/shadow")
async def get_shadow(request: Request, user: CurrentUser = Depends(get_current_user)):
    rows = await get_latest_rows(request, AssetSnapshot)
    return [{
        "fqdn": a.fqdn,
        "discoveredVia": a.attribution_source or "Asset discovery",
        "attributionScore": float(a.attribution_confidence or 0),
        "attributionSignals": [],
        "environment": getattr(a.environment, "value", a.environment),
        "riskScore": float(a.risk_score or 0),
        "status": "Unattributed",
        "evidence": make_evidence(a.evidence),
    } for a in rows if a.is_shadow]


@router.get("/third_parties")
async def get_third_parties(user: CurrentUser = Depends(get_current_user)):
    # No vendor records are fabricated before Neo4j integration.
    return []

@router.get("/third_parties")
async def get_third_parties(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    driver = request.app.state.neo4j_driver
    database = request.app.state.neo4j_repository._database

    async with driver.session(database=database) as session:
        result = await session.run("""
            MATCH (a:Asset)-[r:DEPENDS_ON]->(v:ThirdParty)
            WITH v,
                 collect(DISTINCT a.fqdn) AS assets,
                 collect(DISTINCT r.category) AS categories
            OPTIONAL MATCH (a2:Asset)-[:DEPENDS_ON]->(v)
            OPTIONAL MATCH (a2)-[:RUNS_TECH]->(:Technology)-[:HAS_CVE]->(c:CVE)
            RETURN
                v.name AS vendorName,
                v.evidence AS evidence,
                assets AS dependentAssets,
                size(assets) AS blastRadiusAssets,
                categories AS categories,
                count(DISTINCT c) AS linkedCves
            ORDER BY blastRadiusAssets DESC
        """)

        rows = await result.data()

    output = []

    for row in rows:
        count = int(row["blastRadiusAssets"] or 0)

        if count >= 8:
            concentration = "Critical"
        elif count >= 5:
            concentration = "High"
        elif count >= 2:
            concentration = "Medium"
        else:
            concentration = "Low"

        evidence = row.get("evidence") or {}
        if isinstance(evidence, str):
            import json
            try:
                evidence = json.loads(evidence)
            except (ValueError, TypeError):
                evidence = {}

        categories = row.get("categories") or []
        category = next(
            (str(c) for c in categories if c),
            "OSS Library",
        )

        output.append({
            "vendorName": row.get("vendorName") or "Unknown Vendor",
            "category": category,
            "dependentAssets": row.get("dependentAssets") or [],
            "blastRadiusAssets": count,
            "linkedCves": int(row.get("linkedCves") or 0),
            "concentrationRisk": concentration,
            "evidence": make_evidence(evidence),
        })

    return output
