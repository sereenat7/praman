"""SIEM / Jira / ServiceNow webhook sink for the Mode A simulation.

Stands in for ``SIEM_WEBHOOK_URL`` (``http://sim-webhook:9000/siem``). Each
POST is appended to ``<data_dir>/<channel>.jsonl`` so integration tests
(Phase 5, PRD AC-5) can assert on the exact payloads Praman emitted.
"""

from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request

CHANNELS = ("siem", "jira", "servicenow")
MAX_BODY_BYTES = 1_000_000


def _append(target: Path, record: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def _read_all(target: Path) -> list[dict[str, Any]]:
    if not target.exists():
        return []
    return [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]


def create_app(data_dir: Path) -> FastAPI:
    app = FastAPI(title="sim-webhook", docs_url=None, redoc_url=None, openapi_url=None)

    def _channel_file(channel: str) -> Path:
        if channel not in CHANNELS:
            raise HTTPException(status_code=404, detail=f"unknown channel {channel!r}")
        return data_dir / f"{channel}.jsonl"

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/{channel}", status_code=202)
    async def receive(channel: str, request: Request) -> dict[str, Any]:
        target = _channel_file(channel)
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
        try:
            payload = json.loads(body or b"null")
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="body must be JSON") from exc
        record = {
            "received_at": datetime.now(UTC).isoformat(),
            "content_type": request.headers.get("content-type"),
            "payload": payload,
        }
        await asyncio.to_thread(_append, target, record)
        return {"accepted": True, "channel": channel}

    @app.get("/received/{channel}")
    async def received(channel: str) -> list[dict[str, Any]]:
        return await asyncio.to_thread(_read_all, _channel_file(channel))

    return app


app = create_app(Path(os.environ.get("WEBHOOK_DATA_DIR", "/data")))
