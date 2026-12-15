"""Create the Neo4j constraints and indexes: ``python -m db.bootstrap_graph``."""

from __future__ import annotations

import asyncio

from neo4j import AsyncGraphDatabase

from app.config import get_settings
from db.neo4j_repo import Neo4jRepository


async def bootstrap() -> None:
    settings = get_settings()
    driver = AsyncGraphDatabase.driver(
        settings.neo4j_uri, auth=(settings.neo4j_user, settings.neo4j_password)
    )
    try:
        await driver.verify_connectivity()
        await Neo4jRepository(driver, database=settings.neo4j_database).ensure_schema()
    finally:
        await driver.close()


if __name__ == "__main__":
    asyncio.run(bootstrap())
