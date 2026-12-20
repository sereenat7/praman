"""Live Temporal and Dependency-Track v5 reachability."""

from __future__ import annotations

import json
import urllib.request

import pytest
from temporalio.client import Client

pytestmark = pytest.mark.integration



async def test_temporal_default_namespace(temporal_address: str) -> None:
    client = await Client.connect(temporal_address, namespace="default")
    assert await client.service_client.check_health()


def test_dependency_track_api_version(dtrack_url: str) -> None:
    with urllib.request.urlopen(f"{dtrack_url}/api/version", timeout=10) as resp:  # noqa: S310
        payload = json.load(resp)
    major = int(str(payload["version"]).split(".")[0])
    assert major >= 5
