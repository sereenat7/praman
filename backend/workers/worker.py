"""Temporal worker for Phase 3 discovery: ``python -m workers.worker``.

Wires settings, the TARGET_POLICY gate, the audit sink, PostgreSQL + Neo4j
persistence, HTTP clients and the CLI runner into the activities, then polls
``TEMPORAL_TASK_QUEUE``. Runs inside the ``praman-scanner`` image, which
provides every CLI the activities call.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
from neo4j import AsyncGraphDatabase
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker import Worker

from adapters.base import SubprocessRunner
from app.config import Settings, get_settings
from db.audit import PostgresAuditSink
from db.neo4j_repo import Neo4jRepository
from db.session import create_engine, create_session_factory
from intel.archives import ARCHIVE_HOSTS
from intel.persistence import DiscoveryStore
from intel.tools import ToolBox
from workers.activities_api import ApiActivities
from workers.activities_discovery import DiscoveryActivities
from workers.activities_intel import ThirdPartyIntelActivities
from workers.activities_risk import RiskActivities
from workers.activities_tech import TechActivities
from workers.activities_vuln import VulnerabilityActivities
from workers.discovery_runtime import DiscoveryDeps
from workers.policy_gate import PolicyGate
from workers.workflows import DiscoveryWorkflow

log = logging.getLogger("praman.worker")
USER_AGENT = "praman-discovery/0.3"


@asynccontextmanager
async def build_deps(settings: Settings) -> AsyncIterator[DiscoveryDeps]:
    async with AsyncExitStack() as stack:
        engine = create_engine(settings.postgres_dsn)
        stack.push_async_callback(engine.dispose)
        sessions = create_session_factory(engine)
        driver = AsyncGraphDatabase.driver(
            settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
        )
        stack.push_async_callback(driver.close)
        timeout = httpx.Timeout(settings.adapter_http_timeout_seconds)
        archive_http = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT}
            )
        )
        lab_http = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT},
                trust_env=False,
            )
        )
        feeds_http = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT}
            )
        )
        yield DiscoveryDeps(
            settings=settings,
            gate=PolicyGate.from_path(
                settings.target_policy_path, global_passive_only=settings.passive_only
            ),
            audit=PostgresAuditSink(sessions),
            store=DiscoveryStore(
                sessions, Neo4jRepository(driver, database=settings.neo4j_database)
            ),
            sessions=sessions,
            archive_http=archive_http,
            lab_http=lab_http,
            feeds_http=feeds_http,
            tools=ToolBox(
                SubprocessRunner(), timeout_seconds=settings.scanner_tool_timeout_seconds
            ),
        )


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = get_settings()
    client = await Client.connect(
        settings.temporal_address,
        namespace=settings.temporal_namespace,
        data_converter=pydantic_data_converter,
    )
    async with build_deps(settings) as deps:
        discovery = DiscoveryActivities(deps)
        tech = TechActivities(deps)
        apis = ApiActivities(deps)
        vulnerabilities = VulnerabilityActivities(deps)
        intelligence = ThirdPartyIntelActivities(deps)
        risk = RiskActivities(deps)
        worker = Worker(
            client,
            task_queue=settings.temporal_task_queue,
            workflows=[DiscoveryWorkflow],
            activities=[
                discovery.start_run,
                discovery.passive_sources,
                discovery.collect_captures,
                discovery.map_assets,
                discovery.finish_run,
                tech.fingerprint_tech,
                apis.inventory_apis,
                vulnerabilities.scan,
                intelligence.collect,
                risk.score,
                risk.diff,
            ],
        )
        log.info(
            "praman worker on %s queue=%s PASSIVE_ONLY=%s archive hosts=%s",
            settings.temporal_address,
            settings.temporal_task_queue,
            settings.passive_only,
            sorted(ARCHIVE_HOSTS),
        )
        await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
