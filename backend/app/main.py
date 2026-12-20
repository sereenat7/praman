"""FastAPI application factory: ``uvicorn app.main:app`` (settings come from the environment)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from neo4j import AsyncGraphDatabase
from temporalio.client import Client
from temporalio.contrib.pydantic import pydantic_data_converter

from app.auth import TokenValidator, oidc_endpoints
from app.config import Settings, get_settings
from app.routes import router
from app.state import AppState
from db.neo4j_repo import Neo4jRepository
from db.session import create_engine, create_session_factory
from risk.rules import load_rules
from workers.discovery_types import DiscoveryRequest
from workers.policy_gate import PolicyGate

API_AUDIENCE = "praman"


class TemporalScanStarter:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: Client | None = None

    async def start(self, request: DiscoveryRequest) -> str:
        if self._client is None:
            self._client = await Client.connect(
                self._settings.temporal_address,
                namespace=self._settings.temporal_namespace,
                data_converter=pydantic_data_converter,
            )
        handle = await self._client.start_workflow(
            "DiscoveryWorkflow",
            request,
            id=f"scan-{'-'.join(request.domains)}-{uuid.uuid4().hex[:8]}",
            task_queue=self._settings.temporal_task_queue,
        )
        return handle.id


def create_app(state: AppState | None = None) -> FastAPI:
    """Build the app. Tests pass a ready-made ``state``; production builds one at startup."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if state is not None:
            app.state.praman = state
            app.state.validator = state.validator
            yield
            return
        settings = get_settings()
        issuer, jwks_url = oidc_endpoints(
            settings.auth_sso_integration,
            issuer_override=settings.oidc_issuer,
            jwks_url_override=settings.oidc_jwks_url,
        )
        engine = create_engine(settings.postgres_dsn)
        driver = AsyncGraphDatabase.driver(
            settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
        )
        async with httpx.AsyncClient(timeout=15.0) as http:

            async def fetch_jwks() -> dict[str, object]:
                response = await http.get(jwks_url)
                response.raise_for_status()
                document: dict[str, object] = response.json()
                return document

            built = AppState(
                settings=settings,
                sessions=create_session_factory(engine),
                graph=Neo4jRepository(driver, database=settings.neo4j_database),
                validator=TokenValidator(
                    issuers=[issuer], audience=API_AUDIENCE, fetch_jwks=fetch_jwks
                ),
                gate=PolicyGate.from_path(
                    settings.target_policy_path, global_passive_only=settings.passive_only
                ),
                rules=load_rules(settings.risk_rules_path),
                http=http,
                scans=TemporalScanStarter(settings),
                engine=engine,
            )
            app.state.praman = built
            app.state.validator = built.validator
            try:
                yield
            finally:
                await driver.close()
                await engine.dispose()

    app = FastAPI(title="Praman API", version="1.0.0", lifespan=lifespan)
    app.include_router(router)

    @app.get("/healthz", include_in_schema=False)
    async def liveness() -> dict[str, str]:
        return {"status": "alive"}

    return app


app = create_app()
