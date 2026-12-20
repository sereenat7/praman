"""PRAMAN graph, snapshot diff and audit endpoints."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from app.auth import CurrentUser, get_current_user
from db.models import SnapshotDiff, AuditLog

graph_router = APIRouter(prefix="/graph", tags=["graph"])
diff_router = APIRouter(prefix="/diffs", tags=["diffs"])
audit_router = APIRouter(prefix="/audit", tags=["audit"])

ENVIRONMENTS = {
    "Prod", "UAT", "QA", "Dev", "Test", "Sandbox",
    "Unclassified (Low Confidence)",
}


def ev(raw, source="Neo4j"):
    raw = raw or {}
    return {
        "summary": str(raw.get("summary", "Graph evidence")),
        "sourceLayer": str(raw.get("sourceLayer", source)),
        "confidence": float(raw.get("confidence", 0)),
        "artifactType": "DNS / TLS",
        "rawArtifact": raw,
    }


def label(uid):
    return f"RUN-{str(uid)[:8].upper()}"


@graph_router.get("/attack-paths")
async def attack_graph(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    driver = request.app.state.neo4j_driver
    settings_database = request.app.state.neo4j_repository._database

    async with driver.session(database=settings_database) as session:
        node_result = await session.run("""
            MATCH (n)
            WHERE any(k IN labels(n) WHERE
                k IN ['Asset', 'API', 'Technology', 'ThirdParty', 'CVE', 'BusinessUnit']
            )
            RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props
            ORDER BY labels(n), id
        """)
        node_records = await node_result.data()

        edge_result = await session.run("""
            MATCH (a)-[r]->(b)
            WHERE any(k IN labels(a) WHERE
                k IN ['Asset', 'API', 'Technology', 'ThirdParty', 'CVE', 'BusinessUnit']
            )
            AND any(k IN labels(b) WHERE
                k IN ['Asset', 'API', 'Technology', 'ThirdParty', 'CVE', 'BusinessUnit']
            )
            RETURN elementId(a) AS source,
                   elementId(b) AS target,
                   elementId(r) AS id,
                   type(r) AS relation,
                   properties(r) AS props
            ORDER BY relation, id
        """)
        edge_records = await edge_result.data()

        path_result = await session.run("""
            MATCH (a:Asset)-[r1:RUNS_TECH]->(t:Technology)
                  -[r2:HAS_CVE]->(c:CVE)
            WHERE coalesce(r2.applicable, true) = true
            RETURN elementId(a) AS asset_id,
                   elementId(t) AS tech_id,
                   elementId(c) AS cve_id,
                   elementId(r1) AS edge1,
                   elementId(r2) AS edge2,
                   a.fqdn AS asset,
                   t.product AS product,
                   c.id AS cve,
                   coalesce(c.cvss, 0.0) AS cvss,
                   coalesce(c.epss, 0.0) AS epss,
                   coalesce(c.in_kev, false) AS in_kev,
                   coalesce(r1.confidence, 1.0) AS confidence
            ORDER BY cvss DESC
            LIMIT 50
        """)
        path_records = await path_result.data()

    nodes = []
    node_keys = set()

    for index, record in enumerate(node_records):
        props = record["props"] or {}
        labels = record["labels"] or []
        kind = next(
            (name for name in (
                "Asset", "API", "Technology", "ThirdParty", "CVE", "BusinessUnit"
            ) if name in labels),
            None,
        )
        if not kind:
            continue

        key = str(record["id"])
        node_keys.add(key)

        if kind == "Asset":
            name = props.get("fqdn", key)
        elif kind == "API":
            name = props.get("name") or props.get("key", key)
        elif kind == "Technology":
            name = props.get("product") or props.get("key", key)
        elif kind == "CVE":
            name = props.get("id", key)
        else:
            name = props.get("name", key)

        environment = props.get("environment")
        if environment not in ENVIRONMENTS:
            environment = "Unclassified (Low Confidence)" if kind == "Asset" else None

        raw_evidence = props.get("evidence", {})
        if isinstance(raw_evidence, str):
            import json
            try:
                raw_evidence = json.loads(raw_evidence)
            except (ValueError, TypeError):
                raw_evidence = {"raw": raw_evidence}

        risk = props.get("risk_score", props.get("cvss", 0))
        try:
            risk = float(risk or 0)
        except (ValueError, TypeError):
            risk = 0.0

        nodes.append({
            "key": key,
            "label": str(name),
            "kind": kind,
            "environment": environment,
            "isShadow": bool(props.get("is_shadow", False)),
            "inKev": bool(props.get("in_kev", False)),
            "riskScore": risk,
            "x": float(index % 8),
            "y": float(index // 8),
            "evidence": ev(
                raw_evidence if isinstance(raw_evidence, dict) else {},
                "Neo4j",
            ),
        })

    edges = []
    for record in edge_records:
        source = str(record["source"])
        target = str(record["target"])
        if source not in node_keys or target not in node_keys:
            continue

        props = record["props"] or {}
        try:
            confidence = float(props.get("confidence", 1.0))
        except (ValueError, TypeError):
            confidence = 1.0

        edges.append({
            "key": str(record["id"]),
            "source": source,
            "target": target,
            "relation": str(record["relation"]),
            "confidence": confidence,
        })

    paths = []
    for record in path_records:
        node_path = [
            str(record["asset_id"]),
            str(record["tech_id"]),
            str(record["cve_id"]),
        ]
        edge_path = [
            str(record["edge1"]),
            str(record["edge2"]),
        ]
        probability = max(0.0, min(1.0, float(record["confidence"])))

        paths.append({
            "pathKey": "|".join(edge_path),
            "title": f"{record['asset']} → {record['cve']}",
            "entryAsset": str(record["asset"]),
            "targetAsset": str(record["cve"]),
            "hops": 2,
            "pathProbability": probability,
            "maxRiskScore": float(record["cvss"] or 0),
            "narrative": (
                f"{record['asset']} runs {record['product']}, "
                f"which is linked to {record['cve']}. "
                f"CVSS: {record['cvss']}; EPSS: {record['epss']}; "
                f"KEV: {'Yes' if record['in_kev'] else 'No'}."
            ),
            "nodeKeys": node_path,
            "edgeKeys": edge_path,
        })

    return {"nodes": nodes, "edges": edges, "paths": paths}


@diff_router.get("/{runLabel}")
async def snapshot_diffs(
    runLabel: str,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    async with request.app.state.session_factory() as session:
        result = await session.execute(
            select(SnapshotDiff)
            .order_by(SnapshotDiff.created_at.desc())
            .limit(200)
        )
        rows = result.scalars().all()

        output = []
        for d in rows:
            current = label(d.curr_run_id)
            if current.lower() != runLabel.lower():
                continue

            previous = label(d.prev_run_id)
            summary = d.summary or {}
            output.append({
                "runLabel": current,
                "prevRunLabel": previous,
                "entityType": str(getattr(d.entity_type, "value", d.entity_type)),
                "changeType": str(getattr(d.change_type, "value", d.change_type)),
                "entityName": str(summary.get("entityName", summary.get("fqdn", summary.get("name", "Unknown")))),
                "detail": str(summary.get("detail", summary.get("description", "Snapshot change recorded"))),
                "webhookStatus": "Pending",
                "createdAt": d.created_at.isoformat() if d.created_at else "",
            })

        return output


@audit_router.get("/logs")
async def audit_logs(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    async with request.app.state.session_factory() as session:
        result = await session.execute(
            select(AuditLog)
            .order_by(AuditLog.created_at.desc())
            .limit(200)
        )
        rows = result.scalars().all()

        output = []
        for a in rows:
            details = a.details or {}
            policy_hash = str(details.get("policy_hash", details.get("policyHash", "")))
            output.append({
                "timestamp": a.created_at.isoformat() if a.created_at else "",
                "actor": a.actor,
                "role": a.role,
                "action": a.action,
                "resource": a.resource,
                "policyEnforced": bool(a.policy_enforced),
                "violationCode": details.get("violation_code", details.get("violationCode")),
                "tool": details.get("tool"),
                "policyHashShort": policy_hash[:12],
            })

        return output
