"""Phase 3 end to end on the live stack: DiscoveryWorkflow against labbank.local.

Needs `make up` and `make worker-up` (the scanner image). Verifies PRD AC-3 in
the real pipeline (exactly 2 SHADOW_API on payments.labbank.local), evidence and
confidence on every stored row, audited lab fetches, and the Neo4j graph.
"""

from __future__ import annotations

import os
import uuid

import pytest
from neo4j import AsyncGraphDatabase
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from temporalio.api.enums.v1 import TaskQueueType
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from workers.discovery_types import DiscoveryRequest, DiscoverySummary

pytestmark = pytest.mark.integration
QUEUE = os.environ.get("TEMPORAL_TASK_QUEUE", "praman-scans")


async def _client(address: str) -> Client:
    client = await Client.connect(address, data_converter=pydantic_data_converter)
    pollers = await client.workflow_service.describe_task_queue(
        DescribeTaskQueueRequest(
            namespace="default",
            task_queue=TaskQueue(name=QUEUE),
            task_queue_type=TaskQueueType.TASK_QUEUE_TYPE_WORKFLOW,
        )
    )
    if not pollers.pollers:
        pytest.skip(f"no worker polling '{QUEUE}': run `make worker-up` first")
    return client


async def test_lab_discovery_end_to_end(
    temporal_address: str, postgres_dsn: str, neo4j_uri: str, neo4j_auth: tuple[str, str]
) -> None:
    client = await _client(temporal_address)
    result = await client.execute_workflow(
        "DiscoveryWorkflow",
        DiscoveryRequest(
            domains=("labbank.local",),
            passive_sources=False,
            lab_hosts_from_cmdb=True,
            actor="integration-test",
            role="analyst",
        ),
        id=f"it-discovery-{uuid.uuid4()}",
        task_queue=QUEUE,
        result_type=DiscoverySummary,
    )
    summary = DiscoverySummary.model_validate(result)
    assert summary.status == "COMPLETED", summary.errors
    run_id = summary.run_id

    engine = create_async_engine(postgres_dsn)
    try:
        async with engine.connect() as conn:
            run = (
                await conn.execute(
                    text("SELECT status, summary FROM scan_runs WHERE id = :r"), {"r": run_id}
                )
            ).one()
            assert run.status == "COMPLETED"
            assert run.summary["confidence_table_version"]

            shadows = (
                await conn.execute(
                    text(
                        "SELECT asset_fqdn, base_path, confidence, evidence FROM api_snapshots "
                        "WHERE run_id = :r AND is_shadow ORDER BY base_path"
                    ),
                    {"r": run_id},
                )
            ).all()
            # PRD AC-3: exactly two SHADOW_API findings.
            assert [(s.asset_fqdn, s.base_path) for s in shadows] == [
                ("payments.labbank.local", "/payments/v2/debug/ledger/{id}"),
                ("payments.labbank.local", "/payments/v2/internal/refund-override"),
            ]
            assert all(0.0 < s.confidence <= 1.0 and s.evidence["items"] for s in shadows)

            tech = (
                await conn.execute(
                    text("SELECT confidence, evidence FROM tech_detections WHERE run_id = :r"),
                    {"r": run_id},
                )
            ).all()
            assert tech
            assert all(0.40 <= t.confidence <= 1.0 and t.evidence["items"] for t in tech)

            assets = (
                await conn.execute(
                    text("SELECT count(*) FROM asset_snapshots WHERE run_id = :r"), {"r": run_id}
                )
            ).scalar_one()
            assert assets >= 8

            fetches = (
                (
                    await conn.execute(
                        text(
                            "SELECT resource FROM audit_logs "
                            "WHERE action = 'policy.http_fetch.allow' AND actor = 'praman-worker' "
                            "ORDER BY created_at DESC LIMIT 50"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert fetches
            assert all(".labbank.local" in r for r in fetches)
            assert not any("au.bank.in" in r for r in fetches)
    finally:
        await engine.dispose()

    driver = AsyncGraphDatabase.driver(neo4j_uri, auth=neo4j_auth)
    try:
        async with driver.session() as session:
            record = await (
                await session.run(
                    "MATCH (:Asset {fqdn: 'payments.labbank.local'})-[:EXPOSES_API]->(p:API) "
                    "WHERE p.is_shadow AND p.last_seen_run = $run RETURN count(p) AS n",
                    run=run_id,
                )
            ).single()
            assert record is not None
            assert record["n"] == 2
    finally:
        await driver.close()
