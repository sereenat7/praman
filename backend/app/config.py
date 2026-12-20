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

    oidc_issuer: str = Field(default="http://localhost:8090/labbank", alias="OIDC_ISSUER")
    oidc_jwks_url: str = Field(default="http://localhost:8090/labbank/jwks", alias="OIDC_JWKS_URL")
    oidc_audience: str = Field(default="praman", alias="OIDC_AUDIENCE")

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

    @field_validator("bbot_secrets_path", mode="before")
    @classmethod
    def empty_bbot_secrets_path_is_none(cls, value: object) -> object:
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        return value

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

    # Phase 4 vulnerability & supply-chain intelligence (L3).
    kev_source: str = Field(default="sim_kev://sim/vuln/kev/", alias="KEV_SOURCE")
    """``sim_kev://...`` (Mode A) or ``kev_feeds://public`` (CISA + ENISA feeds)."""
    cisa_kev_url: str = Field(
        default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        alias="CISA_KEV_URL",
    )
    enisa_exploited_url: str = Field(
        default="https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities",
        alias="ENISA_EXPLOITED_URL",
    )
    malicious_packages_source: str = Field(
        default="sim_osv://sim/vuln/malicious-packages/", alias="MALICIOUS_PACKAGES_SOURCE"
    )
    """``sim_osv://`` (Mode A), ``osv_dir:///<mirror>`` or ``ossf_git://github.com/ossf/malicious-packages``."""
    malicious_packages_cache_dir: Path = Field(
        default=REPO_ROOT / "var" / "cache", alias="MALICIOUS_PACKAGES_CACHE_DIR"
    )
    license_policy_path: Path = Field(
        default=REPO_ROOT / "infra" / "dtrack" / "license_policies.yml",
        alias="LICENSE_POLICY_PATH",
    )
    dtrack_sync_enabled: bool = Field(default=True, alias="DTRACK_SYNC_ENABLED")
    trivy_offline: bool = Field(default=False, alias="TRIVY_OFFLINE")
    trivy_db_repository: str | None = Field(default=None, alias="TRIVY_DB_REPOSITORY")
    trivy_config_targets: str = Field(default="infra,sim/services", alias="TRIVY_CONFIG_TARGETS")
    """Comma-separated directories (relative to SIM_ROOT or absolute) for IaC checks."""
    trivy_image_targets: str = Field(default="", alias="TRIVY_IMAGE_TARGETS")
    """Comma-separated ``<image-ref>@<application>`` scanned with ``trivy image`` (Mode B)."""
    guarddog_enabled: bool = Field(default=True, alias="GUARDDOG_ENABLED")
    guarddog_max_packages: int = Field(default=200, ge=0, le=5000, alias="GUARDDOG_MAX_PACKAGES")
    nuclei_templates: str = Field(
        default="http/misconfiguration,http/exposures,http/cves", alias="NUCLEI_TEMPLATES"
    )
    """Comma-separated template paths; Nuclei runs only where TARGET_POLICY allows it (lab)."""

    # Phase 5 threat, leak and vendor advisory sources.
    threat_intel_source: str = Field(
        default="sim_stix://sim/intel/stix-bundle.json", alias="THREAT_INTEL_SOURCE"
    )
    ransomware_intel_sources: str = Field(
        default="sim_ransom://sim/intel/ransomware-claims.json",
        alias="RANSOMWARE_INTEL_SOURCES",
    )
    code_leak_sources: str = Field(
        default="sim_trufflehog://sim/intel/leak-seed", alias="CODE_LEAK_SOURCES"
    )
    leak_fingerprint_salt: str = Field(
        default="praman-mode-a-simulation", alias="LEAK_FINGERPRINT_SALT"
    )
    vendor_catalog_path: Path = Field(
        default=REPO_ROOT / "sim" / "intel" / "vendors.json", alias="VENDOR_CATALOG_PATH"
    )
    intel_source_allowlist: str = Field(default="", alias="INTEL_SOURCE_ALLOWLIST")
    opencti_api_token: SecretStr | None = Field(default=None, alias="OPENCTI_API_TOKEN")
    taxii_api_token: SecretStr | None = Field(default=None, alias="TAXII_API_TOKEN")

    # Phase 6 scoring inputs and outbound webhooks.
    risk_rules_path: Path = Field(
        default=REPO_ROOT / "infra" / "risk_rules.yml", alias="RISK_RULES_PATH"
    )
    bia_source: str = Field(default="sim_bia://sim/bia/bia.json", alias="BIA_SOURCE")
    webhook_lab_hosts: str = Field(default="sim-webhook", alias="WEBHOOK_LAB_HOSTS")
    """Comma-separated hosts allowed over plain HTTP (the Mode A simulation sink only)."""
    jira_webhook_url: str = Field(default="", alias="JIRA_WEBHOOK_URL")
    servicenow_webhook_url: str = Field(default="", alias="SERVICENOW_WEBHOOK_URL")

    # Private-VPC LLM and the hybrid environment classifier.
    llm_model: str = Field(default="praman-judge", alias="LLM_MODEL")
    llm_api_key: SecretStr | None = Field(default=None, alias="LLM_API_KEY")
    llm_timeout_seconds: float = Field(default=120.0, gt=0, alias="LLM_TIMEOUT_SECONDS")
    llm_judge_max_findings: int = Field(default=200, ge=0, le=10000, alias="LLM_JUDGE_MAX_FINDINGS")
    llm_remediation_max_findings: int = Field(
        default=200, ge=0, le=10000, alias="LLM_REMEDIATION_MAX_FINDINGS"
    )
    ml_model_dir: Path = Field(default=REPO_ROOT / "var" / "models", alias="ML_MODEL_DIR")
    gliclass_model: str = Field(default="knowledgator/gliclass-small-v1.0", alias="GLICLASS_MODEL")
    """Hugging Face id or a local directory (Mode B: a mirrored path, HF_HUB_OFFLINE=1)."""
    setfit_base_model: str = Field(
        default="sentence-transformers/paraphrase-mpnet-base-v2", alias="SETFIT_BASE_MODEL"
    )
    setfit_min_labels_per_class: int = Field(
        default=10, ge=10, le=50, alias="SETFIT_MIN_LABELS_PER_CLASS"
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
        return ensure_private_llm_url(value)


PUBLIC_LLM_SUFFIXES: tuple[str, ...] = (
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


def ensure_private_llm_url(value: str) -> str:
    """Return ``value`` if it is an absolute URL that is not a public LLM API, else raise."""
    host = (urlparse(value).hostname or "").lower()
    if not host:
        raise ValueError("LLM_BASE_URL must be an absolute URL inside the private VPC")
    if any(host == s or host.endswith("." + s) for s in PUBLIC_LLM_SUFFIXES):
        raise ValueError(
            f"LLM_BASE_URL host '{host}' is a public LLM API; bank data must stay in the VPC"
        )
    return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide cached settings instance."""
    return Settings()
