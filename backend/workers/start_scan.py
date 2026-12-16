"""Start a discovery run and wait for its summary.

    python -m workers.start_scan --lab                 # Mode A lab: labbank.local, CMDB-seeded
    python -m workers.start_scan --domain au.bank.in   # passive discovery (asks for --confirm)

The passive run sends the domain name to third-party data sources (BBOT
passive modules, urlscan.io, Wayback Machine). It never contacts bank hosts,
but it is an outward action, so it requires ``--confirm``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid

from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from app.config import get_settings
from workers.discovery_types import DiscoveryRequest, DiscoverySummary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--lab", action="store_true", help="Mode A lab run on labbank.local")
    target.add_argument("--domain", action="append", help="registered domain for passive discovery")
    parser.add_argument("--confirm", action="store_true", help="confirm a passive internet run")
    parser.add_argument("--actor", default="cli")
    return parser.parse_args(argv)


def build_request(args: argparse.Namespace) -> DiscoveryRequest:
    if args.lab:
        return DiscoveryRequest(
            domains=("labbank.local",),
            passive_sources=False,
            lab_hosts_from_cmdb=True,
            actor=args.actor,
            role="analyst",
        )
    if not args.confirm:
        raise SystemExit(
            "passive discovery queries third-party datasets about "
            f"{', '.join(args.domain)}; re-run with --confirm to proceed"
        )
    return DiscoveryRequest(domains=tuple(args.domain), actor=args.actor, role="analyst")


async def run(request: DiscoveryRequest) -> DiscoverySummary:
    settings = get_settings()
    client = await Client.connect(
        settings.temporal_address,
        namespace=settings.temporal_namespace,
        data_converter=pydantic_data_converter,
    )
    result = await client.execute_workflow(
        "DiscoveryWorkflow",
        request,
        id=f"discovery-{uuid.uuid4()}",
        task_queue=settings.temporal_task_queue,
        result_type=DiscoverySummary,
    )
    return DiscoverySummary.model_validate(result)


def main(argv: list[str] | None = None) -> int:
    summary = asyncio.run(run(build_request(parse_args(argv))))
    print(json.dumps(summary.model_dump(mode="json"), indent=2))
    return 0 if summary.status == "COMPLETED" else 1


if __name__ == "__main__":
    sys.exit(main())
