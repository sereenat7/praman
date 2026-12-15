"""Settings: Mode A defaults and private-VPC LLM guardrail."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import PlatformMode, Settings


def test_mode_a_defaults_match_architecture() -> None:
    s = Settings()
    assert s.platform_mode is PlatformMode.A
    assert s.passive_only is True
    assert s.asset_inventory_source == "sim_csv://sim/data/cmdb_assets.csv"
    assert s.postgres_dsn == "postgresql+asyncpg://easm:easm@postgres:5432/easm"
    assert s.neo4j_uri == "bolt://neo4j:7687"
    assert s.temporal_address == "temporal:7233"
    assert s.dependency_track_url == "http://dtrack-apiserver:8080"
    assert s.llm_base_url == "http://vllm:8000/v1"
    assert s.target_policy_path.name == "target_policy.yml"
    assert s.target_policy_path.is_file()


def test_mode_b_is_env_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLATFORM_MODE", "B")
    monkeypatch.setenv("ASSET_INVENTORY_SOURCE", "servicenow://cmdb.bank.internal")
    monkeypatch.setenv("PASSIVE_ONLY", "false")
    s = Settings()
    assert s.platform_mode is PlatformMode.B
    assert s.asset_inventory_source == "servicenow://cmdb.bank.internal"
    assert s.passive_only is False


@pytest.mark.parametrize(
    "url",
    [
        "https://api.openai.com/v1",
        "https://api.anthropic.com/v1",
        "https://generativelanguage.googleapis.com/v1",
        "https://openrouter.ai/api/v1",
        "not-a-url",
    ],
)
def test_public_llm_endpoints_rejected(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("LLM_BASE_URL", url)
    with pytest.raises(ValidationError):
        Settings()


def test_private_llm_endpoint_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "http://vllm.ai-vpc.bank.internal:8000/v1")
    assert Settings().llm_base_url.startswith("http://vllm.ai-vpc")
