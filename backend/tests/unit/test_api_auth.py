"""AC-6: unauthenticated requests are 401; the auditor cannot change anything (403)."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI

from app.auth import AuthError, Role, TokenValidator, oidc_endpoints
from app.config import REPO_ROOT, Settings
from app.main import create_app
from app.state import AppState
from risk.rules import load_rules
from workers.discovery_types import DiscoveryRequest
from workers.policy_gate import PolicyGate

ISSUER = "http://127.0.0.1:8090/labbank"
KID = "test-key"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks(key: rsa.RSAPrivateKey = KEY, kid: str = KID) -> dict[str, Any]:
    public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {"keys": [{**public, "kid": kid, "alg": "RS256", "use": "sig"}]}


def token(
    roles: list[str] | str | None = None,
    *,
    key: rsa.RSAPrivateKey = KEY,
    kid: str = KID,
    issuer: str = ISSUER,
    audience: str = "praman",
    expires_in: int = 3600,
    claim: str = "roles",
    subject: str = "analyst@labbank.local",
) -> str:
    claims: dict[str, Any] = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "exp": int(time.time()) + expires_in,
        "name": "Test User",
    }
    if roles is not None:
        claims[claim] = roles
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})


async def _jwks_fetch() -> dict[str, Any]:
    return _jwks()


def _validator() -> TokenValidator:
    return TokenValidator(issuers=[ISSUER], audience="praman", fetch_jwks=_jwks_fetch)


class _Result:
    def scalars(self) -> _Result:
        return self

    def all(self) -> list[Any]:
        return []

    def first(self) -> None:
        return None


class FakeSession:
    added: list[Any]

    def __init__(self, log: list[Any]) -> None:
        self.added = log

    async def __aenter__(self) -> FakeSession:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    def begin(self) -> FakeSession:
        return self

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def execute(self, *_a: object, **_k: object) -> _Result:
        return _Result()

    async def scalar(self, *_a: object, **_k: object) -> Any:
        return None

    async def get(self, *_a: object, **_k: object) -> Any:
        return None


class FakeStarter:
    def __init__(self) -> None:
        self.started: list[DiscoveryRequest] = []

    async def start(self, request: DiscoveryRequest) -> str:
        self.started.append(request)
        return "scan-test-0001"


class FakeGraph:
    async def read_graph(self, **_: object) -> list[Any]:
        return []

    async def ensure_schema(self) -> None:
        return None

    async def attack_path(self, *_: object) -> None:
        return None


@pytest.fixture
def harness() -> tuple[FastAPI, list[Any], FakeStarter]:
    log: list[Any] = []
    starter = FakeStarter()
    state = AppState(
        settings=Settings(),
        sessions=lambda: FakeSession(log),  # type: ignore[arg-type]
        graph=FakeGraph(),  # type: ignore[arg-type]
        validator=_validator(),
        gate=PolicyGate.from_path(
            REPO_ROOT / "infra" / "target_policy.yml", global_passive_only=True
        ),
        rules=load_rules(REPO_ROOT / "infra" / "risk_rules.yml"),
        http=httpx.AsyncClient(),
        scans=starter,
    )
    return create_app(state), log, starter


@asynccontextmanager
async def client_for(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


def bearer(*roles: str, **kw: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {token(list(roles), **kw)}"}


READ_ROUTES = [
    "/api/v1/health",
    "/api/v1/dashboard/executive",
    "/api/v1/inventories/assets",
    "/api/v1/findings/some|finding",
    "/api/v1/leads",
    "/api/v1/vendors/advisories",
    "/api/v1/graph/attack-paths",
    "/api/v1/diffs/latest",
    "/api/v1/evaluation/latest",
    "/api/v1/audit/logs",
]
WRITE_ROUTES = [
    ("/api/v1/scans/trigger", {"domains": ["labbank.local"]}),
    ("/api/v1/findings/f/vex", {"state": "not_affected", "justification": "not loaded at runtime"}),
    ("/api/v1/findings/f/status", {"status": "IN_PROGRESS"}),
    ("/api/v1/leads/indicator::src::abc/status", {"status": "DISMISSED"}),
    ("/api/v1/vendors/advisories/V::A/status", {"status": "IN_PROGRESS"}),
    ("/api/v1/classifiers/env/feedback", {"fqdn": "a.labbank.local", "environment": "Dev"}),
]


@pytest.mark.parametrize("path", READ_ROUTES)
async def test_every_read_route_requires_a_token(harness: Any, path: str) -> None:
    async with client_for(harness[0]) as client:
        response = await client.get(path)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(("path", "body"), WRITE_ROUTES)
async def test_every_write_route_requires_a_token(
    harness: Any, path: str, body: dict[str, Any]
) -> None:
    async with client_for(harness[0]) as client:
        response = await client.post(path, json=body)
    assert response.status_code == 401


@pytest.mark.parametrize(("path", "body"), WRITE_ROUTES)
async def test_auditor_cannot_change_anything(
    harness: Any, path: str, body: dict[str, Any]
) -> None:
    app, log, starter = harness
    async with client_for(app) as client:
        response = await client.post(path, json=body, headers=bearer("auditor"))
    assert response.status_code == 403
    assert starter.started == []
    assert log == []  # nothing was written, not even an audit row


async def test_only_admin_and_auditor_may_read_the_audit_ledger(harness: Any) -> None:
    app, _, _ = harness
    async with client_for(app) as client:
        analyst = await client.get("/api/v1/audit/logs", headers=bearer("analyst"))
        auditor = await client.get("/api/v1/audit/logs", headers=bearer("auditor"))
        admin = await client.get("/api/v1/audit/logs", headers=bearer("admin"))
    assert analyst.status_code == 403
    assert auditor.status_code == 200
    assert admin.status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        {"Authorization": "Basic abc"},
        {"Authorization": "Bearer not-a-jwt"},
        bearer("admin", key=OTHER),  # signed with an untrusted key
        bearer("admin", expires_in=-60),  # expired
        bearer("admin", audience="someone-else"),
        bearer("admin", issuer="http://evil.example/realm"),
        bearer("admin", kid="unknown-kid"),
    ],
)
async def test_bad_tokens_are_401(harness: Any, headers: dict[str, str]) -> None:
    async with client_for(harness[0]) as client:
        response = await client.get("/api/v1/leads", headers=headers)
    assert response.status_code == 401


async def test_valid_token_without_a_platform_role_is_403(harness: Any) -> None:
    async with client_for(harness[0]) as client:
        none = await client.get("/api/v1/leads", headers=bearer())
        unknown = await client.get("/api/v1/leads", headers=bearer("superuser"))
    assert none.status_code == 403
    assert unknown.status_code == 403


async def test_analyst_can_start_an_in_scope_scan_and_it_is_audited(harness: Any) -> None:
    app, log, starter = harness
    async with client_for(app) as client:
        response = await client.post(
            "/api/v1/scans/trigger",
            json={
                "domains": ["labbank.local"],
                "passive_sources": False,
                "lab_hosts_from_cmdb": True,
            },
            headers=bearer("analyst"),
        )
    assert response.status_code == 200
    assert response.json()["workflow_ref"] == "scan-test-0001"
    assert starter.started[0].actor == "analyst@labbank.local"
    assert [row.action for row in log] == ["api.scan.trigger"]


async def test_out_of_scope_scan_is_refused_and_audited(harness: Any) -> None:
    app, log, starter = harness
    async with client_for(app) as client:
        response = await client.post(
            "/api/v1/scans/trigger", json={"domains": ["evil.example"]}, headers=bearer("admin")
        )
    assert response.status_code == 403
    assert starter.started == []
    assert [row.action for row in log] == ["api.scan.denied"]


async def test_request_bodies_reject_unknown_fields_and_bad_values(harness: Any) -> None:
    async with client_for(harness[0]) as client:
        extra = await client.post(
            "/api/v1/scans/trigger",
            json={"domains": ["labbank.local"], "run_as": "root"},
            headers=bearer("admin"),
        )
        short = await client.post(
            "/api/v1/findings/f/vex",
            json={"state": "not_affected", "justification": "no"},
            headers=bearer("analyst"),
        )
        bad_env = await client.post(
            "/api/v1/classifiers/env/feedback",
            json={"fqdn": "a.labbank.local", "environment": "Production"},
            headers=bearer("analyst"),
        )
    assert extra.status_code == short.status_code == bad_env.status_code == 422


async def test_liveness_is_open_and_openapi_documents_every_route(harness: Any) -> None:
    async with client_for(harness[0]) as client:
        assert (await client.get("/healthz")).status_code == 200
        paths = (await client.get("/openapi.json")).json()["paths"]
    assert "/api/v1/leads" in paths
    assert "/api/v1/scans/trigger" in paths


# --- the validator itself -------------------------------------------------------------------
async def test_roles_come_from_the_roles_or_groups_claim() -> None:
    v = _validator()
    assert (await v.validate(token(["analyst"]))).roles == {Role.ANALYST}
    assert (await v.validate(token(["admin", "auditor", "nope"], claim="groups"))).roles == {
        Role.ADMIN,
        Role.AUDITOR,
    }
    assert (await v.validate(token("auditor"))).roles == {Role.AUDITOR}  # a single string


async def test_unknown_key_id_triggers_one_refetch_then_fails() -> None:
    calls = 0

    async def fetch() -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return _jwks()

    v = TokenValidator(issuers=[ISSUER], audience="praman", fetch_jwks=fetch)
    await v.validate(token(["admin"]))
    await v.validate(token(["admin"]))
    assert calls == 1  # keys are cached
    with pytest.raises(AuthError):
        await v.validate(token(["admin"], kid="rotated"))
    assert calls == 2  # one refresh for the unknown key id


async def test_jwks_outage_is_an_authentication_failure_not_a_crash() -> None:
    async def down() -> dict[str, Any]:
        raise httpx.ConnectError("idp down")

    v = TokenValidator(issuers=[ISSUER], audience="praman", fetch_jwks=down)
    with pytest.raises(AuthError):
        await v.validate(token(["admin"]))


def test_oidc_endpoints_from_the_sso_setting() -> None:
    assert oidc_endpoints("oidc_mock://http://mock-oidc:8080/labbank") == (
        "http://mock-oidc:8080/labbank",
        "http://mock-oidc:8080/labbank/jwks",
    )
    assert oidc_endpoints("oidc_enterprise://https://sso.bank.internal/realm/")[0] == (
        "https://sso.bank.internal/realm"
    )
    assert oidc_endpoints(
        "oidc_mock://http://mock-oidc:8080/labbank",
        issuer_override="http://localhost:8090/labbank",
        jwks_url_override="http://mock-oidc:8080/labbank/jwks",
    ) == (
        "http://localhost:8090/labbank",
        "http://mock-oidc:8080/labbank/jwks",
    )
    for bad in ("saml://x", "oidc_mock://", "http://x"):
        with pytest.raises(ValueError, match="AUTH_SSO_INTEGRATION"):
            oidc_endpoints(bad)
