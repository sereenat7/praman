"""Generate sim/logs/waf_access.jsonl — synthetic WAF access log for labbank.local.

The log is deterministic (fixed seed and start time) so it can be committed and
re-verified with ``--check``. It contains:

* traffic to every documented operation in sim/specs (OpenAPI, SOAP, GraphQL);
* scanner noise that never yields a working endpoint (404s and WAF-blocked 403s);
* EXACTLY TWO undocumented endpoints that answer 2xx on payments.labbank.local:
  ``POST /payments/v2/internal/refund-override`` and
  ``GET /payments/v2/debug/ledger/{accountId}`` (PRD AC-3).

Shadow-API rule used by Phase 3 (and asserted by backend/tests/unit/test_sim_dataset.py):
a (host, method, templated path) observed with at least one 2xx response that
matches no documented operation for that host is a shadow API.

Usage:
    python sim/scripts/generate_waf_logs.py           # rewrite the committed log
    python sim/scripts/generate_waf_logs.py --check   # exit 1 if the committed log differs
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

SEED = 20261215
START = datetime(2026, 12, 1, 0, 0, 0, tzinfo=UTC)
TOTAL_EVENTS = 400
OUTPUT = Path(__file__).resolve().parents[1] / "logs" / "waf_access.jsonl"

CLIENT_IPS = [f"198.51.100.{n}" for n in range(10, 40)] + [f"203.0.113.{n}" for n in range(60, 80)]
SCANNER_IPS = ["192.0.2.66", "192.0.2.67", "192.0.2.99"]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "LabBankMobile/5.12.0 (Android 15; Pixel 9)",
    "okhttp/4.12.0",
]
SCANNER_AGENTS = ["Mozilla/5.0 zgrab/0.x", "python-requests/2.32.3", "Nuclei - Open-source project"]

PathFactory = Callable[[random.Random], str]
Route = tuple[int, str, str, PathFactory, tuple[int, ...]]


def _account(rng: random.Random) -> str:
    return f"ACC{rng.randint(100000, 999999)}"


def _transfer(rng: random.Random) -> str:
    return f"TRF{rng.randint(10000000, 99999999)}"


# (weight, host, method, path factory, status choices)
DOCUMENTED: list[Route] = [
    (30, "netbanking.labbank.local", "GET", lambda r: "/netbanking/v1/accounts", (200, 200, 401)),
    (
        25,
        "netbanking.labbank.local",
        "GET",
        lambda r: f"/netbanking/v1/accounts/{_account(r)}",
        (200, 200, 404),
    ),
    (
        25,
        "netbanking.labbank.local",
        "GET",
        lambda r: f"/netbanking/v1/accounts/{_account(r)}/transactions?from=2026-11-01",
        (200,),
    ),
    (8, "netbanking.labbank.local", "POST", lambda r: "/netbanking/v1/beneficiaries", (201, 400)),
    (15, "netbanking.labbank.local", "GET", lambda r: "/netbanking/v1/profile", (200,)),
    (25, "payments.labbank.local", "POST", lambda r: "/payments/v2/transfers", (201, 201, 422)),
    (
        15,
        "payments.labbank.local",
        "GET",
        lambda r: f"/payments/v2/transfers/{_transfer(r)}",
        (200,),
    ),
    (
        20,
        "payments.labbank.local",
        "GET",
        lambda r: f"/payments/v2/transfers/{_transfer(r)}/status",
        (200,),
    ),
    (12, "payments.labbank.local", "POST", lambda r: "/payments/v2/upi/collect", (202,)),
    (10, "payments.labbank.local", "GET", lambda r: "/payments/v2/health", (200,)),
    (
        18,
        "corebanking.labbank.local",
        "POST",
        lambda r: "/corebanking/services/AccountService",
        (200, 500),
    ),
    (
        2,
        "corebanking.labbank.local",
        "GET",
        lambda r: "/corebanking/services/AccountService?wsdl",
        (200,),
    ),
    (25, "graphql.labbank.local", "POST", lambda r: "/graphql", (200,)),
]

# The two seeded shadow endpoints: always 2xx so they qualify as working endpoints.
SHADOW: list[Route] = [
    (
        6,
        "payments.labbank.local",
        "POST",
        lambda r: "/payments/v2/internal/refund-override",
        (200,),
    ),
    (
        9,
        "payments.labbank.local",
        "GET",
        lambda r: f"/payments/v2/debug/ledger/{_account(r)}",
        (200,),
    ),
]

# Probes for paths that do not exist or are blocked: never 2xx, so never shadow APIs.
NOISE: list[Route] = [
    (6, "payments.labbank.local", "GET", lambda r: "/payments/v2/admin", (404,)),
    (5, "netbanking.labbank.local", "GET", lambda r: "/.env", (403,)),
    (5, "netbanking.labbank.local", "GET", lambda r: "/wp-admin/install.php", (403,)),
    (4, "graphql.labbank.local", "GET", lambda r: "/graphiql", (404,)),
    (4, "payments.labbank.local", "GET", lambda r: "/payments/v1/transfers", (404,)),
    (
        4,
        "netbanking.labbank.local",
        "GET",
        lambda r: "/netbanking/v1/accounts/../../etc/passwd",
        (403,),
    ),
]


def generate() -> list[dict[str, object]]:
    rng = random.Random(SEED)  # noqa: S311 - deterministic synthetic data, not security
    population: list[tuple[str, Route]] = (
        [("documented", e) for e in DOCUMENTED]
        + [("shadow", e) for e in SHADOW]
        + [("noise", e) for e in NOISE]
    )
    weights = [route[0] for _, route in population]
    guaranteed_shadow = sum(route[0] for route in SHADOW)

    events: list[dict[str, object]] = []
    moment = START
    for index in range(TOTAL_EVENTS):
        if index < guaranteed_shadow:
            kind, route = "shadow", SHADOW[index % len(SHADOW)]
        else:
            kind, route = rng.choices(population, weights)[0]
        _, host, method, factory, statuses = route
        moment += timedelta(seconds=rng.randint(5, 240))
        status = rng.choice(statuses)
        blocked = status == 403
        scanner = kind == "noise"
        events.append(
            {
                "ts": moment.isoformat().replace("+00:00", "Z"),
                "host": host,
                "method": method,
                "uri": factory(rng),
                "status": status,
                "bytes": 0 if blocked else rng.randint(120, 18000),
                "client_ip": rng.choice(SCANNER_IPS if scanner else CLIENT_IPS),
                "ua": rng.choice(SCANNER_AGENTS if scanner else USER_AGENTS),
                "waf_action": "block" if blocked else "allow",
                "rule_id": "LB-942100" if blocked else None,
                "authorization": "absent" if scanner or status == 401 else "present",
                "request_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
            }
        )
    events.sort(key=lambda e: str(e["ts"]))
    return events


def render(events: list[dict[str, object]]) -> str:
    return "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in events)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the labbank.local WAF access log.")
    parser.add_argument("--check", action="store_true", help="verify the committed log")
    args = parser.parse_args(argv)
    content = render(generate())
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != content:
            print(f"{OUTPUT} is out of date; run without --check", file=sys.stderr)
            return 1
        print(f"{OUTPUT} is up to date ({TOTAL_EVENTS} events)")
        return 0
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(content, encoding="utf-8")
    print(f"wrote {TOTAL_EVENTS} events to {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
