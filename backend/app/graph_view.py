"""Turn Neo4j edges into the node/edge model the Sigma.js graph renders (Design.md section 5).

Pure. Node ids are ``Label:name`` (names, never database ids). Colour is a *role* token the UI
maps to the design system; size grows logarithmically with the shown Expected Risk.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

from db.neo4j_repo import NODE_KEY

LABEL_TYPE = {
    "Asset": "asset",
    "API": "api",
    "Technology": "technology",
    "ThirdParty": "third_party",
    "CVE": "cve",
    "VendorAdvisory": "advisory",
    "IP": "ip",
    "ASN": "asn",
}
SEVERITY_ROLE = {
    "Act": "sev-critical",
    "Attend": "sev-high",
    "Track*": "sev-medium",
    "Track": "sev-low",
}


def node_id(label: str, props: Mapping[str, Any]) -> str:
    return f"{label}:{props.get(NODE_KEY.get(label, 'name'), '')}"


def _display(label: str, props: Mapping[str, Any]) -> str:
    if label == "API":
        return str(props.get("name") or props.get("base_path") or props.get("key", ""))
    if label == "Technology":
        product = props.get("product") or props.get("key", "")
        return f"{product} {props.get('version', '')}".strip()
    return str(props.get(NODE_KEY.get(label, "name"), ""))


def _size(shown_risk: int | None) -> float:
    return round(4 + 4 * math.log10(1 + max(shown_risk or 0, 0)), 2)


def build_graph(
    rows: Sequence[Mapping[str, Any]],
    *,
    asset_risk: Mapping[str, int],
    cve_tier: Mapping[str, str],
    environment: str | None = None,
    kev_only: bool = False,
    kev_cves: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(label: str, props: Mapping[str, Any]) -> str:
        nid = node_id(label, props)
        if nid not in nodes:
            role = LABEL_TYPE.get(label, "other")
            color = role
            if label == "Asset":
                color = "asset-shadow" if props.get("is_shadow") else "asset"
            elif label == "API":
                color = "api-shadow" if props.get("is_shadow") else "api"
            elif label == "CVE":
                color = SEVERITY_ROLE.get(cve_tier.get(str(props.get("id")), ""), "sev-low")
            nodes[nid] = {
                "id": nid,
                "label": _display(label, props),
                "type": role,
                "color_role": color,
                "size": _size(asset_risk.get(str(props.get("fqdn"))) if label == "Asset" else None),
                "environment": props.get("environment"),
                "is_shadow": bool(props.get("is_shadow")),
                "in_kev": label == "CVE" and str(props.get("id")) in kev_cves,
                "internet_facing": bool(props.get("internet_facing")),
                "confidence": props.get("confidence") or props.get("env_confidence"),
            }
        return nid

    for row in rows:
        src = add(row["source_label"], row["source"])
        dst = add(row["target_label"], row["target"])
        props = row.get("rel_props") or {}
        edges[(src, dst, row["rel"])] = {
            "source": src,
            "target": dst,
            "kind": row["rel"],
            "confidence": props.get("confidence"),
            "evidence": props.get("evidence"),
        }
    if environment:
        keep = {
            k for k, n in nodes.items() if n["type"] != "asset" or n["environment"] == environment
        }
        nodes = {k: v for k, v in nodes.items() if k in keep}
    if kev_only:
        keep = {k for k, n in nodes.items() if n["in_kev"]}
        linked = {e["source"] for e in edges.values() if e["target"] in keep} | keep
        linked |= {e["target"] for e in edges.values() if e["source"] in linked}
        nodes = {k: v for k, v in nodes.items() if k in linked}
    ordered_edges = [
        e for _, e in sorted(edges.items()) if e["source"] in nodes and e["target"] in nodes
    ]
    return {"nodes": sorted(nodes.values(), key=lambda n: n["id"]), "edges": ordered_edges}


def path_steps(path: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Hops of a shortest attack path as readable steps."""
    nodes = path["nodes"]
    steps = []
    for i, rel in enumerate(path["rels"]):
        src, dst = nodes[i], nodes[i + 1]
        props = rel.get("props") or {}
        steps.append(
            {
                "src": _display(src["label"], src["props"]),
                "dst": _display(dst["label"], dst["props"]),
                "kind": rel["type"],
                "confidence": str(props.get("confidence", "1.00")),
                "evidence": str(props.get("evidence") or f"{rel['type']} relationship"),
                "src_id": node_id(src["label"], src["props"]),
                "dst_id": node_id(dst["label"], dst["props"]),
            }
        )
    return steps
