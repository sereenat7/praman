"""Endpoints for the live Docker stack started by ``infra/docker-compose.yml``.

Point PRAMAN_IT_POSTGRES_DSN at a DISPOSABLE database: the migration test
downgrades to base and upgrades again.
"""

from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture(scope="session")
def postgres_dsn() -> str:
    return os.environ.get(
        "PRAMAN_IT_POSTGRES_DSN", "postgresql+asyncpg://easm:easm@127.0.0.1:5432/easm"
    )


@pytest.fixture(scope="session")
def disposable_postgres_dsn() -> str:
    """A THROWAWAY database: the migration tests downgrade to base and write test rows.

    ``make integration`` creates ``praman_it`` and sets ``PRAMAN_IT_DISPOSABLE_DSN``; the
    destructive tests are skipped, never pointed at the live database, when it is unset.
    """
    dsn = os.environ.get("PRAMAN_IT_DISPOSABLE_DSN")
    if not dsn:
        pytest.skip("set PRAMAN_IT_DISPOSABLE_DSN to a throwaway database (make integration does)")
    if not dsn.rsplit("/", 1)[-1].endswith("_it"):
        pytest.fail("PRAMAN_IT_DISPOSABLE_DSN must name a database ending in '_it'")
    return dsn


@pytest.fixture(scope="session")
def neo4j_uri() -> str:
    return os.environ.get("PRAMAN_IT_NEO4J_URI", "bolt://127.0.0.1:7687")


@pytest.fixture(scope="session")
def neo4j_auth() -> tuple[str, str]:
    return ("neo4j", os.environ.get("NEO4J_PASSWORD", "praman-neo4j"))


@pytest.fixture(scope="session")
def temporal_address() -> str:
    return os.environ.get("PRAMAN_IT_TEMPORAL_ADDRESS", "127.0.0.1:7233")


@pytest.fixture(scope="session")
def dtrack_url() -> str:
    return os.environ.get("PRAMAN_IT_DTRACK_URL", "http://127.0.0.1:8081")
