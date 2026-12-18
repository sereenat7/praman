"""Shared dependencies for the Phase 3 discovery activities.

* :class:`DiscoveryDeps` bundles settings, the TARGET_POLICY gate, the audit
  sink, the persistence store, HTTP clients and the CLI runner.
* :class:`ArtifactStore` keeps per-run intermediate data on disk
  (``DISCOVERY_ARTIFACT_DIR/<run_id>/``) so Temporal history stays small.
* :func:`activity_errors` maps failures onto Temporal retry semantics: policy
  violations and malformed inputs are non-retryable, outages are retryable.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TypeVar

import httpx
from pydantic import BaseModel, TypeAdapter
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from temporalio import activity
from temporalio.exceptions import ApplicationError

from adapters.base import AdapterError
from app.config import Settings
from intel.persistence import DiscoveryStore
from intel.tools import ToolBox
from workers.policy_gate import AuditSink, PolicyGate, PolicyViolationError

ModelT = TypeVar("ModelT", bound=BaseModel)

SYSTEM_ACTOR = "praman-worker"


@dataclass
class DiscoveryDeps:
    settings: Settings
    gate: PolicyGate
    audit: AuditSink
    store: DiscoveryStore
    archive_http: httpx.AsyncClient
    """Talks only to urlscan.io / web.archive.org (guarded in intel.archives)."""
    lab_http: httpx.AsyncClient
    """Fetches lab pages; every URL is gated by PolicyGate.enforce_http_fetch first."""
    feeds_http: httpx.AsyncClient
    tools: ToolBox
    sessions: async_sessionmaker[AsyncSession] | None = None
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    @property
    def artifacts(self) -> ArtifactStore:
        return ArtifactStore(self.settings.discovery_artifact_dir)


class ArtifactStore:
    """JSON files under ``<base>/<run_id>/``."""

    def __init__(self, base: Path) -> None:
        self._base = base

    def run_dir(self, run_id: str) -> Path:
        uuid.UUID(run_id)  # never let a crafted run id escape the base directory
        path = self._base / run_id
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return path

    def write(self, run_id: str, name: str, items: Sequence[BaseModel]) -> Path:
        path = self.run_dir(run_id) / f"{name}.json"
        adapter: TypeAdapter[list[BaseModel]] = TypeAdapter(list[BaseModel])
        path.write_bytes(adapter.dump_json(list(items), serialize_as_any=True))
        return path

    def read(self, run_id: str, name: str, model: type[ModelT]) -> list[ModelT]:
        path = self.run_dir(run_id) / f"{name}.json"
        if not path.exists():
            return []
        return TypeAdapter(list[model]).validate_json(path.read_bytes())  # type: ignore[valid-type]


@asynccontextmanager
async def heartbeating(interval: float = 20.0) -> AsyncIterator[None]:
    """Heartbeat while a long tool runs, so Temporal can detect a dead worker."""

    async def beat() -> None:
        while True:
            activity.heartbeat()
            await asyncio.sleep(interval)

    task = asyncio.create_task(beat()) if activity.in_activity() else None
    try:
        yield
    finally:
        if task is not None:
            task.cancel()


def to_application_error(exc: Exception) -> ApplicationError:
    if isinstance(exc, PolicyViolationError):
        return ApplicationError(
            f"TARGET_POLICY blocked {exc.tool.value}: {exc.message}",
            {"violation": exc.code.value, "targets": list(exc.targets)},
            type="PolicyViolation",
            non_retryable=True,
        )
    if isinstance(exc, AdapterError):
        return ApplicationError(
            str(exc), type=f"Adapter.{exc.code.value}", non_retryable=not exc.retryable
        )
    return ApplicationError(str(exc), type=type(exc).__name__)


@asynccontextmanager
async def activity_errors() -> AsyncIterator[None]:
    try:
        yield
    except ApplicationError:
        raise
    except (PolicyViolationError, AdapterError, ValueError, OSError) as exc:
        raise to_application_error(exc) from exc


def run_uuid(run_id: str) -> uuid.UUID:
    return uuid.UUID(run_id)
