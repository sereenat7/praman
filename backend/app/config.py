"""Runtime settings shared by the API, Temporal workers and adapters.

Every value is read from environment variables so that switching from Mode A
(public ``au.bank.in`` + ``labbank.local`` simulation) to Mode B (full banking
mode) is a configuration change only. Variable names match
``docs/architecture.md`` section 2.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class PlatformMode(StrEnum):
    """Deployment mode. Mode A = public + simulated internal, Mode B = full banking."""

    A = "A"
    B = "B"


class Settings(BaseSettings):
    """Typed view of the platform environment."""

    model_config = SettingsConfigDict(env_file=None, extra="ignore", frozen=True)

    platform_mode: PlatformMode = Field(default=PlatformMode.A, alias="PLATFORM_MODE")
    passive_only: bool = Field(default=True, alias="PASSIVE_ONLY")
    target_policy_path: Path = Field(
        default=REPO_ROOT / "infra" / "target_policy.yml", alias="TARGET_POLICY_PATH"
    )

    asset_inventory_source: str = Field(
        default="sim_csv://sim/data/cmdb_assets.csv", alias="ASSET_INVENTORY_SOURCE"
    )
    api_spec_source: str = Field(default="sim_dir://sim/specs/", alias="API_SPEC_SOURCE")
    traffic_telemetry_source: str = Field(
        default="sim_waf://sim/logs/waf_access.jsonl", alias="TRAFFIC_TELEMETRY_SOURCE"
    )
    sbom_source: str = Field(default="sim_sbom://sim/sboms/", alias="SBOM_SOURCE")
    cloud_inventory_source: str = Field(
        default="sim_cloud://sim/data/cloudlist.json", alias="CLOUD_INVENTORY_SOURCE"
    )
    auth_sso_integration: str = Field(
        default="oidc_mock://http://mock-oidc:8080/labbank", alias="AUTH_SSO_INTEGRATION"
    )

    # Mode A dataset root (contains sim/). Adapters refuse paths outside <root>/sim.
    sim_root: Path = Field(default=REPO_ROOT, alias="SIM_ROOT")
    adapter_http_timeout_seconds: float = Field(
        default=30.0, gt=0, alias="ADAPTER_HTTP_TIMEOUT_SECONDS"
    )
    adapter_command_timeout_seconds: float = Field(
        default=300.0, gt=0, alias="ADAPTER_COMMAND_TIMEOUT_SECONDS"
    )
    # Bank-internal CA bundle for Mode B HTTPS integrations.
    adapter_ca_bundle: Path | None = Field(default=None, alias="ADAPTER_CA_BUNDLE")

    # Mode B adapter secrets (never embedded in *_SOURCE URIs).
    servicenow_token: SecretStr | None = Field(default=None, alias="SERVICENOW_TOKEN")
    netbox_token: SecretStr | None = Field(default=None, alias="NETBOX_TOKEN")
    kong_admin_token: SecretStr | None = Field(default=None, alias="KONG_ADMIN_TOKEN")
    apigee_access_token: SecretStr | None = Field(default=None, alias="APIGEE_ACCESS_TOKEN")
    git_specs_token: SecretStr | None = Field(default=None, alias="GIT_SPECS_TOKEN")
    waf_stream_token: SecretStr | None = Field(default=None, alias="WAF_STREAM_TOKEN")
    dtrack_api_key: SecretStr | None = Field(default=None, alias="DTRACK_API_KEY")
    pixie_api_key: SecretStr | None = Field(default=None, alias="PX_API_KEY")
    coroot_api_key: SecretStr | None = Field(default=None, alias="COROOT_API_KEY")

    # Phase 3 discovery (L1/L2).
    urlscan_api_key: SecretStr | None = Field(default=None, alias="URLSCAN_API_KEY")
    bbot_secrets_path: Path | None = Field(default=None, alias="BBOT_SECRETS_PATH")
    discovery_artifact_dir: Path = Field(
        default=REPO_ROOT / "var" / "runs", alias="DISCOVERY_ARTIFACT_DIR"
    )
    """Per-run intermediate files shared by discovery activities (a shared volume in prod)."""
    host_inventory_source: str = Field(
        default="sim_osquery://sim/data/osquery_results.log", alias="HOST_INVENTORY_SOURCE"
    )
    runtime_service_map_source: str = Field(
        default="sim_coroot://sim/data/coroot_applications.json",
        alias="RUNTIME_SERVICE_MAP_SOURCE",
    )
    code_route_sources: str = Field(default="sim/services", alias="CODE_ROUTE_SOURCES")
    """Comma-separated source trees Semgrep scans for route definitions (T2.2)."""
    sbom_generation_targets: str = Field(default="", alias="SBOM_GENERATION_TARGETS")
    """Comma-separated ``<image-ref or dir:path>@<application>`` for syft/cdxgen (Mode B)."""
    max_capture_hosts: int = Field(default=50, ge=0, le=1000, alias="MAX_CAPTURE_HOSTS")
    scanner_tool_timeout_seconds: float = Field(
        default=3600.0, gt=0, alias="SCANNER_TOOL_TIMEOUT_SECONDS"
    )

    postgres_dsn: str = Field(
        default="postgresql+asyncpg://easm:easm@postgres:5432/easm", alias="POSTGRES_DSN"
    )
    neo4j_uri: str = Field(default="bolt://neo4j:7687", alias="NEO4J_URI")
    neo4j_user: str = Field(default="neo4j", alias="NEO4J_USER")
    neo4j_password: str = Field(default="praman-neo4j", alias="NEO4J_PASSWORD")
    neo4j_database: str = Field(default="neo4j", alias="NEO4J_DATABASE")
    temporal_address: str = Field(default="temporal:7233", alias="TEMPORAL_ADDRESS")
    temporal_namespace: str = Field(default="default", alias="TEMPORAL_NAMESPACE")
    temporal_task_queue: str = Field(default="praman-scans", alias="TEMPORAL_TASK_QUEUE")
    dependency_track_url: str = Field(
        default="http://dtrack-apiserver:8080", alias="DEPENDENCY_TRACK_URL"
    )
    llm_base_url: str = Field(default="http://vllm:8000/v1", alias="LLM_BASE_URL")
    siem_webhook_url: str = Field(default="http://sim-webhook:9000/siem", alias="SIEM_WEBHOOK_URL")

    @field_validator("llm_base_url")
    @classmethod
    def _llm_must_be_private(cls, value: str) -> str:
        """Refuse well-known public LLM SaaS endpoints (CLAUDE.md hard never #2)."""
        host = (urlparse(value).hostname or "").lower()
        public_llm_suffixes = (
            "openai.com",
            "anthropic.com",
            "googleapis.com",
            "mistral.ai",
            "cohere.ai",
            "cohere.com",
            "together.xyz",
            "groq.com",
            "openrouter.ai",
            "deepseek.com",
            "x.ai",
            "perplexity.ai",
        )
        if not host:
            raise ValueError("LLM_BASE_URL must be an absolute URL inside the private VPC")
        if any(host == s or host.endswith("." + s) for s in public_llm_suffixes):
            raise ValueError(
                f"LLM_BASE_URL host '{host}' is a public LLM API; bank data must stay in the VPC"
            )
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide cached settings instance."""
    return Settings()
