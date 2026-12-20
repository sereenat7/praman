"""PRAMAN FastAPI application."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from neo4j import AsyncGraphDatabase

from app.api.health import router as health_router
from app.api.auth_routes import router as auth_router
from app.config import get_settings
from db.session import create_engine, create_session_factory
from db.neo4j_repo import Neo4jRepository
from app.api.dashboard import router as dashboard_router
from app.api.inventory import router as inventory_router
from app.api.scans import router as scans_router
from app.api.activity import graph_router, diff_router, audit_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage PostgreSQL and Neo4j connection lifecycles."""
    settings = get_settings()

    engine = create_engine(settings.postgres_dsn)
    app.state.db_engine = engine
    app.state.session_factory = create_session_factory(engine)

    neo4j_driver = AsyncGraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )
    app.state.neo4j_driver = neo4j_driver
    app.state.neo4j_repository = Neo4jRepository(
        neo4j_driver,
        database=settings.neo4j_database,
    )

    try:
        await neo4j_driver.verify_connectivity()
        await app.state.neo4j_repository.ensure_schema()
        yield
    finally:
        await neo4j_driver.close()
        await engine.dispose()


app = FastAPI(
    title="PRAMAN API",
    description="Enterprise Attack Surface Management Platform API",
    version="0.1.0",
    openapi_url="/api/v1/openapi.json",
    docs_url="/api/v1/docs",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(health_router, prefix="/api/v1")
app.include_router(auth_router, prefix="/api/v1")
app.include_router(dashboard_router, prefix="/api/v1")
app.include_router(inventory_router, prefix="/api/v1")
app.include_router(scans_router, prefix="/api/v1")
app.include_router(graph_router, prefix="/api/v1")
app.include_router(diff_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")


@app.get("/")
async def root() -> dict[str, str]:
    return {"name": "PRAMAN API", "status": "running"}
