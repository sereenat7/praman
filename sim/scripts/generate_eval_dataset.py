"""Generate sim/eval/dataset.json: the labelled dataset for the baseline-vs-platform benchmark.

Deterministic (fixed seed, stdlib only) so it can be committed and re-verified with ``--check``.
See docs/Evaluation.md section 2. The dataset holds:

* assets with a ground-truth environment, some with misleading hostnames, and the observable
  features a classifier may use;
* candidate findings ("clusters") emitted by one to three sources, so duplicates exist on
  purpose, each with ground truth: ``actionable``, ``kev``, ``applicable``, accepted VEX;
* injected changes (new subdomain, CVE, malicious package, vendor advisory, lead) with the
  snapshot at which each appears;
* a ``tune`` / ``test`` split fixed by the seed. Only ``tune`` may be used to choose tau, the hop
  limit or the non-CVE mapping; ``test`` produces the reported numbers.

The "expert" labels are a stated rule over latent variables, not real analyst judgement; the
report says so. LLM and text-classifier outputs are RECORDED here (replay mode) so the harness
is deterministic and needs no GPU; a live run records its mode in the report.

Usage:
    python sim/scripts/generate_eval_dataset.py           # rewrite the committed dataset
    python sim/scripts/generate_eval_dataset.py --check   # exit 1 if the committed file differs
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

SEED = 20261220
VERSION = "eval-1.0.0"
OUTPUT = Path(__file__).resolve().parents[1] / "eval" / "dataset.json"
START = datetime(2026, 11, 2, 0, 0, 0, tzinfo=UTC)
SNAPSHOTS = 8  # weekly scans
DOMAIN = "eval.example"

# CVSS vectors with their v3.1/v4.0 base scores (checked against the `cvss` library in tests).
VECTORS: list[tuple[str, str, str]] = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "9.8", "w5"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "10.0", "w2"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "8.8", "w4"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "8.8", "w3"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "7.8", "w3"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "6.5", "w4"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "4.2", "w3"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "3.3", "w2"),
]
ENVIRONMENTS = ["Prod", "UAT", "QA", "Dev", "Test", "Sandbox"]
ENV_WORD = {"UAT": "uat", "QA": "qa", "Dev": "dev", "Test": "test", "Sandbox": "sandbox"}
APPS = ["netbanking", "payments", "cards", "loans", "onboarding", "statements", "fx", "rewards"]
SOURCES = {  # source -> (confidence centre, probability it carries a raw evidence artifact)
    "sbom": (0.95, 0.95),
    "trivy": (0.90, 0.95),
    "dependency-track": (0.85, 0.90),
    "runtime": (0.80, 0.55),
    "fingerprint": (0.60, 0.35),
    "archive": (0.45, 0.30),
}
MISCONFIG_IDS = ["missing-content-security-policy", "missing-x-frame-options", "missing-dmarc",
                 "missing-spf", "permissive-spf", "exposed-sensitive-path"]  # fmt: skip
KINDS = [("CVE", 70), ("MISCONFIG", 14), ("MALICIOUS_PACKAGE", 6), ("VENDOR_ADVISORY", 6),
         ("SHADOW_API", 4)]  # fmt: skip


def _weighted(rng: random.Random, items: list[tuple[str, int]]) -> str:
    total = sum(w for _, w in items)
    pick = rng.random() * total
    for item, weight in items:
        pick -= weight
        if pick < 0:
            return item
    return items[-1][0]


def _split(key: str) -> str:
    digest = hashlib.sha256(f"{SEED}:{key}".encode()).digest()
    return "tune" if digest[0] % 2 == 0 else "test"


def _recorded_text_probs(rng: random.Random, truth: str, *, misleading: bool) -> dict[str, float]:
    """A recorded zero-shot/SetFit answer: usually right, sometimes confidently wrong."""
    right = rng.random() < (0.62 if misleading else 0.88)
    top = truth if right else rng.choice([e for e in ENVIRONMENTS if e != truth])
    p_top = round(rng.uniform(0.55, 0.97), 4)
    rest = [e for e in ENVIRONMENTS if e != top]
    weights = [rng.random() + 0.05 for _ in rest]
    scale = (1.0 - p_top) / sum(weights)
    probs = {top: p_top, **{e: round(w * scale, 4) for e, w in zip(rest, weights, strict=True)}}
    return dict(sorted(probs.items()))


def _build_assets(rng: random.Random) -> list[dict[str, object]]:
    assets: list[dict[str, object]] = []
    for app in APPS:
        for env in ENVIRONMENTS:
            if env != "Prod" and rng.random() < 0.4:
                continue  # not every app has every environment
            misleading = rng.random() < 0.22
            if env == "Prod":
                host = f"{app}.{DOMAIN}"
                if misleading:  # a production host with a non-production-looking name
                    host = f"{rng.choice(['dev', 'test', 'qa'])}-{app}.{DOMAIN}"
            else:
                host = f"{ENV_WORD[env]}-{app}.{DOMAIN}"
                if misleading:  # a non-production host with a neutral or production-like name
                    host = f"{app}{rng.choice(['2', '-new', '-v2'])}.{DOMAIN}"
            prod = env == "Prod"
            facing = prod and rng.random() < 0.85 or (not prod and rng.random() < 0.15)
            cmdb_roll = rng.random()
            cmdb = env if cmdb_roll < 0.62 else (None if cmdb_roll < 0.85 else
                                                 rng.choice([e for e in ENVIRONMENTS if e != env]))
            titles = [f"{app.title()} {env}"] if rng.random() < 0.45 and not prod else []
            headers = [f"x-environment={env.lower()}"] if rng.random() < 0.25 else []
            assets.append({
                "fqdn": host,
                "true_environment": env,
                "misleading_name": misleading,
                "internet_facing": facing,
                "cmdb_environment": cmdb,
                "page_titles": titles,
                "env_headers": headers,
                "has_http": rng.random() < 0.9,
                "requests": rng.randint(200, 5000) if prod else rng.randint(0, 120),
                "authenticated_ratio": round(rng.uniform(0.5, 0.9) if prod else rng.uniform(0, 0.4), 2),
                "edge_protected": prod and facing,
                "recorded_text_model": _recorded_text_probs(rng, env, misleading=misleading),
                "bia": {
                    "mission_prevalence": "Essential" if prod and app in APPS[:3] else
                    ("Support" if prod else "Minimal"),
                    "well_being": "Irreversible" if prod and app in APPS[:2] else
                    ("Material" if prod else "Minimal"),
                    "cr": "H" if prod else "L", "ir": "H" if prod else "L", "ar": "M",
                },
                "first_snapshot": 0,
                "split": _split(host),
            })  # fmt: skip
    return sorted(assets, key=lambda a: str(a["fqdn"]))


def _trust_links(rng: random.Random, assets: list[dict[str, object]]) -> list[dict[str, object]]:
    links = []
    by_env: dict[str, list[str]] = {}
    for a in assets:
        by_env.setdefault(str(a["true_environment"]), []).append(str(a["fqdn"]))
    for src in by_env.get("Dev", []) + by_env.get("UAT", []):
        if rng.random() < 0.45 and by_env.get("Prod"):
            links.append({"src": src, "dst": rng.choice(by_env["Prod"]), "kind": "shared-credentials",
                          "confidence": f"{rng.choice([0.4, 0.5, 0.6, 0.8]):.2f}",
                          "evidence": "non-production host shares a production credential"})  # fmt: skip
    prod = by_env.get("Prod", [])
    for _ in range(max(2, len(prod) // 3)):
        a, b = rng.sample(prod, 2)
        links.append({"src": a, "dst": b, "kind": "service-call", "confidence": "0.90",
                      "evidence": "documented service dependency"})  # fmt: skip
    unique = {(lk["src"], lk["dst"], lk["kind"]): lk for lk in links}
    return [unique[k] for k in sorted(unique)]


def _reachable(assets: list[dict[str, object]], links: list[dict[str, object]]) -> set[str]:
    reached = {str(a["fqdn"]) for a in assets if a["internet_facing"]}
    changed = True
    while changed:
        changed = False
        for lk in links:
            if lk["src"] in reached and float(str(lk["confidence"])) >= 0.5 and lk["dst"] not in reached:
                reached.add(str(lk["dst"]))
                changed = True
    return reached


def _observations(rng: random.Random) -> list[dict[str, object]]:
    count = rng.choices([1, 2, 3], weights=[5, 3, 2])[0]
    out = []
    for source in rng.sample(sorted(SOURCES), count):
        centre, evidence_p = SOURCES[source]
        out.append({
            "source": source,
            "confidence": round(min(1.0, max(0.2, rng.gauss(centre, 0.07))), 2),
            "has_evidence": rng.random() < evidence_p,
        })  # fmt: skip
    return sorted(out, key=lambda o: str(o["source"]))


def _build_clusters(
    rng: random.Random, assets: list[dict[str, object]], reach: set[str]
) -> list[dict[str, object]]:
    clusters: list[dict[str, object]] = []
    vector_items = [(f"{v}|{s}", int(w[1:])) for v, s, w in VECTORS]
    used_misconfig: set[tuple[str, str]] = set()
    for index in range(1, 141):
        kind = _weighted(rng, KINDS)
        asset = rng.choice(assets)
        host = str(asset["fqdn"])
        cluster_id = f"c{index:03d}"
        misconfig_id = ""
        if kind == "MISCONFIG":
            free = [m for m in MISCONFIG_IDS if (host, m) not in used_misconfig]
            if not free:  # every check already reported on this host: report a CVE instead
                kind = "CVE"
            else:
                misconfig_id = rng.choice(free)
                used_misconfig.add((host, misconfig_id))
        reachable = host in reach
        kev = kind == "CVE" and rng.random() < (0.24 if reachable else 0.06)
        applicable = kev or kind not in {"CVE", "VENDOR_ADVISORY"} or rng.random() < 0.7
        vex = None
        if not applicable and rng.random() < 0.5:
            vex = "not_affected"
        vector, base = _weighted(rng, vector_items).split("|")
        if kind == "MISCONFIG":
            vector, base = "", str(rng.choice(["4.0", "5.0", "9.0"]))
        elif kind in {"MALICIOUS_PACKAGE", "SHADOW_API"}:
            vector, base = "", "10.0" if kind == "MALICIOUS_PACKAGE" else "8.0"
        epss = round(0.9 + rng.random() * 0.099, 5) if kev else round(rng.random() ** 3, 5)
        prod = asset["true_environment"] == "Prod"
        actionable = applicable and vex is None and reachable and (prod or kev
                                                                   or kind == "MALICIOUS_PACKAGE")
        recorded = (
            round(rng.uniform(0.75, 1.0), 2) if applicable and rng.random() < 0.9
            else round(rng.uniform(0.0, 0.35), 2) if not applicable and rng.random() < 0.8
            else round(rng.random(), 2)
        )
        clusters.append({
            "id": cluster_id,
            "kind": kind,
            "identifier": {"CVE": f"CVE-2026-{1000 + index}", "MISCONFIG": misconfig_id,
                "MALICIOUS_PACKAGE": f"MAL-2026-{index:04d}", "VENDOR_ADVISORY": f"ADV-2026-{index:03d}",
                "SHADOW_API": f"shadow-{index:03d}"}[kind],
            "asset": host,
            "cvss_vector": vector,
            "cvss_base": base,
            "epss": f"{epss:.5f}",
            "in_kev": kev,
            "recorded_ai_applicability": f"{recorded:.2f}",
            "observations": _observations(rng),
            "first_snapshot": 0,
            "truth": {"actionable": actionable, "kev": kev, "applicable": applicable,
                      "reachable": reachable, "vex": vex},
            "split": _split(cluster_id),
        })  # fmt: skip
    return clusters


def build() -> dict[str, object]:
    rng = random.Random(SEED)  # noqa: S311 - reproducible test data, not security
    assets = _build_assets(rng)
    links = _trust_links(rng, assets)
    reach = _reachable(assets, links)
    clusters = _build_clusters(rng, assets, reach)
    changes: list[dict[str, object]] = []
    stamps = [START + timedelta(weeks=i) for i in range(SNAPSHOTS)]
    # injected clusters appear at later snapshots
    for cluster in rng.sample(clusters, 18):
        k = rng.randint(1, SNAPSHOTS - 1)
        cluster["first_snapshot"] = k
        hours = rng.randint(1, 160)
        changes.append({
            "kind": {"CVE": "cve", "MALICIOUS_PACKAGE": "malicious_package",
                     "VENDOR_ADVISORY": "vendor_advisory"}.get(str(cluster["kind"]), "finding"),
            "ref": cluster["id"], "name": f"{cluster['identifier']} on {cluster['asset']}",
            "snapshot": k, "injected_at": (stamps[k] - timedelta(hours=hours)).isoformat(),
            "split": cluster["split"],
        })  # fmt: skip
    # injected subdomains (new assets) and leads
    for i in range(4):
        k = rng.randint(1, SNAPSHOTS - 1)
        host = f"new{i + 1}-{rng.choice(APPS)}.{DOMAIN}"
        env = rng.choice(["Dev", "Test", "Prod"])
        assets.append({
            "fqdn": host, "true_environment": env, "misleading_name": False,
            "internet_facing": True, "cmdb_environment": None, "page_titles": [], "env_headers": [],
            "has_http": True, "requests": rng.randint(0, 80), "authenticated_ratio": 0.0,
            "edge_protected": False,
            "recorded_text_model": _recorded_text_probs(rng, env, misleading=False),
            "bia": {"mission_prevalence": "Minimal", "well_being": "Minimal",
                    "cr": "L", "ir": "L", "ar": "L"},
            "first_snapshot": k, "split": _split(host),
        })  # fmt: skip
        changes.append({
            "kind": "subdomain", "ref": host, "name": host, "snapshot": k,
            "injected_at": (stamps[k] - timedelta(hours=rng.randint(1, 160))).isoformat(),
            "split": _split(host),
        })  # fmt: skip
    for i in range(3):
        k = rng.randint(1, SNAPSHOTS - 1)
        name = f"lead-{i + 1:02d} mentions {rng.choice(APPS)}.{DOMAIN}"
        changes.append({
            "kind": "lead", "ref": f"lead-{i + 1:02d}", "name": name, "snapshot": k,
            "injected_at": (stamps[k] - timedelta(hours=rng.randint(1, 160))).isoformat(),
            "split": _split(name),
        })  # fmt: skip
    assets.sort(key=lambda a: str(a["fqdn"]))
    changes.sort(key=lambda c: (int(str(c["snapshot"])), str(c["ref"])))
    return {
        "version": VERSION,
        "seed": SEED,
        "labels": "ground truth is a stated expert rule over latent variables, not analyst judgement",
        "llm_mode": "replay",
        "snapshots": [{"index": i, "at": ts.isoformat()} for i, ts in enumerate(stamps)],
        "assets": assets,
        "trust_links": links,
        "clusters": clusters,
        "injected_changes": changes,
    }


def render() -> str:
    return json.dumps(build(), indent=1, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the committed dataset")
    args = parser.parse_args()
    text = render()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
            print(f"{OUTPUT} is out of date; run without --check", file=sys.stderr)
            return 1
        print(f"{OUTPUT} is up to date")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUTPUT} ({len(text)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
