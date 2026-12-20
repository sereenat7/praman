"""Shared, injectable application state for the API (settings, stores, validator, gate)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import httpx
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.auth import TokenValidator
from app.config import Settings
from db.neo4j_repo import Neo4jRepository
from risk.rules import RiskRules
from workers.discovery_types import DiscoveryRequest
from workers.policy_gate import PolicyGate


class ScanStarter(Protocol):
    async def start(self, request: DiscoveryRequest) -> str:
        """Start the discovery workflow and return its human-readable reference."""
        ...


@dataclass
class AppState:
    settings: Settings
    sessions: async_sessionmaker[AsyncSession]
    graph: Neo4jRepository
    validator: TokenValidator
    gate: PolicyGate
    rules: RiskRules
    http: httpx.AsyncClient
    scans: ScanStarter
    engine: AsyncEngine | None = None
