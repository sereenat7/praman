"""labbank mock services and the webhook sink, exercised in-process."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.testclient import TestClient

from tests.unit.adapter_fixtures import SIM

AUTH = {"Authorization": "Bearer lab-token"}


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


labbank = _load("labbank_app", SIM / "services" / "labbank" / "labbank_app.py")
webhook = _load("webhook_sink_app", SIM / "services" / "webhook_sink" / "webhook_sink_app.py")


def _client(service: str) -> TestClient:
    return TestClient(labbank.create_app(service, spec_dir=SIM / "specs"))


def test_netbanking_requires_bearer_and_serves_documented_routes() -> None:
    client = _client("netbanking")
    assert client.get("/netbanking/v1/accounts").status_code == 401
    response = client.get("/netbanking/v1/accounts/ACC123456/transactions", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["Server"] == "nginx/1.24.0"
    assert client.post("/netbanking/v1/beneficiaries", json={}, headers=AUTH).status_code == 400


def test_payments_serves_the_two_shadow_routes_unauthenticated() -> None:
    client = _client("payments")
    assert client.post("/payments/v2/internal/refund-override").status_code == 200
    assert client.get("/payments/v2/debug/ledger/ACC123456").status_code == 200
    assert client.get("/payments/v2/admin").status_code == 404
    assert client.get("/payments/v2/health").json() == {"status": "UP"}


@pytest.mark.parametrize("service", ["netbanking", "corebanking", "graphql"])
def test_shadow_routes_exist_only_on_payments(service: str) -> None:
    client = _client(service)
    assert client.post("/payments/v2/internal/refund-override").status_code == 404


@pytest.mark.parametrize("service", ["netbanking", "payments", "corebanking", "graphql"])
def test_framework_docs_are_not_exposed(service: str) -> None:
    client = _client(service)
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert client.get(path).status_code == 404
    assert client.get("/healthz").json()["service"] == service


def test_corebanking_serves_wsdl_and_soap() -> None:
    client = _client("corebanking")
    wsdl = client.get("/corebanking/services/AccountService?wsdl")
    assert wsdl.status_code == 200
    assert b"AccountService" in wsdl.content
    answer = client.post(
        "/corebanking/services/AccountService",
        headers={"SOAPAction": '"urn:labbank:corebanking:account:7.2#GetAccountBalance"'},
        content=b"<soap:Envelope/>",
    )
    assert answer.status_code == 200
    assert b"<balance>" in answer.content
    fault = client.post("/corebanking/services/AccountService", headers={"SOAPAction": "x"})
    assert fault.status_code == 500


def test_graphql_answers_queries_but_not_introspection() -> None:
    client = _client("graphql")
    data = client.post("/graphql", json={"query": "{ customer(id: 1) { id } }"}).json()
    assert data["data"]["customer"]["id"] == "CUST000123"
    introspection = client.post("/graphql", json={"query": "{ __schema { types { name } } }"})
    assert "errors" in introspection.json()


def test_unknown_service_rejected() -> None:
    with pytest.raises(ValueError, match="LABBANK_SERVICE"):
        labbank.create_app("mainframe")


def test_webhook_sink_records_payloads(tmp_path: Path) -> None:
    client = TestClient(webhook.create_app(tmp_path))
    assert client.get("/received/siem").json() == []
    response = client.post("/siem", json={"event": "NEW_SUBDOMAIN", "asset": "x.labbank.local"})
    assert response.status_code == 202
    (record,) = client.get("/received/siem").json()
    assert record["payload"] == {"event": "NEW_SUBDOMAIN", "asset": "x.labbank.local"}
    assert (tmp_path / "siem.jsonl").is_file()
    assert client.post("/slack", json={}).status_code == 404
    assert client.post("/jira", content=b"not json").status_code == 400
