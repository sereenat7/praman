"""labbank.local mock banking services (Mode A simulation).

One image, four personalities selected by ``LABBANK_SERVICE``:

* ``netbanking``  — REST, sim/specs/openapi/netbanking-v1.yaml
* ``payments``    — REST, sim/specs/openapi/payments-v2.json, plus the TWO
  undocumented (shadow) routes seeded in sim/logs/waf_access.jsonl
* ``corebanking`` — SOAP 1.1, sim/specs/wsdl/corebanking-account.wsdl
* ``graphql``     — GraphQL, sim/specs/graphql/customer-gateway.graphql

All data is synthetic. FastAPI's own /docs and /openapi.json are disabled so
the only documentation is the spec set under sim/specs.
"""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

SERVICES = ("netbanking", "payments", "corebanking", "graphql")

# Response headers that give Phase 3 passive tech detection realistic signals.
TECH_HEADERS: dict[str, dict[str, str]] = {
    "netbanking": {"Server": "nginx/1.24.0", "X-Powered-By": "Express"},
    "payments": {"Server": "Apache-Coyote/1.1", "X-Application-Context": "payments-service:prod"},
    "corebanking": {"Server": "Apache-CXF/3.4.4"},
    "graphql": {"Server": "uvicorn", "X-Powered-By": "graphql-core/3.2.3"},
}

SOAP_RESPONSES: dict[str, str] = {
    "GetAccountBalance": (
        "<tns:GetAccountBalanceResponse xmlns:tns='urn:labbank:corebanking:account:7.2'>"
        "<balance>125430.55</balance><currency>INR</currency>"
        "</tns:GetAccountBalanceResponse>"
    ),
    "GetCustomerProfile": (
        "<tns:GetCustomerProfileResponse xmlns:tns='urn:labbank:corebanking:account:7.2'>"
        "<customerId>CUST000123</customerId><segment>Retail</segment>"
        "</tns:GetCustomerProfileResponse>"
    ),
}


def _require_bearer(authorization: str | None) -> None:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")


def _soap_envelope(body: str) -> str:
    return (
        "<?xml version='1.0' encoding='UTF-8'?>"
        "<soap:Envelope xmlns:soap='http://schemas.xmlsoap.org/soap/envelope/'>"
        f"<soap:Body>{body}</soap:Body></soap:Envelope>"
    )


def _add_netbanking(app: FastAPI) -> None:
    base = "/netbanking/v1"

    @app.get(f"{base}/accounts")
    async def list_accounts(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"accounts": [{"id": "ACC100001", "type": "SAVINGS", "currency": "INR"}]}

    @app.get(f"{base}/accounts/{{account_id}}")
    async def get_account(
        account_id: str, authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"id": account_id, "type": "SAVINGS", "balance": 54210.0, "currency": "INR"}

    @app.get(f"{base}/accounts/{{account_id}}/transactions")
    async def list_transactions(
        account_id: str, authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"accountId": account_id, "transactions": []}

    @app.post(f"{base}/beneficiaries", status_code=201)
    async def add_beneficiary(
        payload: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        missing = {"name", "accountNumber", "ifsc"} - payload.keys()
        if missing:
            raise HTTPException(status_code=400, detail=f"missing {sorted(missing)}")
        return {"id": "BEN000001", "status": "PENDING_COOLING_PERIOD"}

    @app.get(f"{base}/profile")
    async def profile(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"customerId": "CUST000123", "displayName": "Lab Customer"}


def _add_payments(app: FastAPI) -> None:
    base = "/payments/v2"

    @app.post(f"{base}/transfers", status_code=201)
    async def create_transfer(
        payload: dict[str, Any], authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        if not {"fromAccount", "toAccount", "amount"} <= payload.keys():
            raise HTTPException(status_code=422, detail="fromAccount, toAccount, amount required")
        return {"transferId": "TRF10000001", "status": "ACCEPTED"}

    @app.get(f"{base}/transfers/{{transfer_id}}")
    async def get_transfer(
        transfer_id: str, authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"transferId": transfer_id, "amount": 2500.0, "currency": "INR"}

    @app.get(f"{base}/transfers/{{transfer_id}}/status")
    async def transfer_status(
        transfer_id: str, authorization: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"transferId": transfer_id, "status": "SETTLED"}

    @app.post(f"{base}/upi/collect", status_code=202)
    async def upi_collect(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _require_bearer(authorization)
        return {"collectId": "UPI000001", "status": "QUEUED"}

    @app.get(f"{base}/health")
    async def payments_health() -> dict[str, str]:
        return {"status": "UP"}

    # ---- SHADOW APIs: deliberately absent from payments-v2.json (PRD AC-3) ----
    @app.post(f"{base}/internal/refund-override")
    async def refund_override() -> dict[str, Any]:
        return {"overrideId": "OVR000001", "status": "APPLIED"}

    @app.get(f"{base}/debug/ledger/{{account_id}}")
    async def debug_ledger(account_id: str) -> dict[str, Any]:
        return {"accountId": account_id, "ledger": [{"entry": "OPENING", "amount": 0.0}]}


def _add_corebanking(app: FastAPI, spec_dir: Path) -> None:
    endpoint = "/corebanking/services/AccountService"
    wsdl = spec_dir / "wsdl" / "corebanking-account.wsdl"

    @app.get(endpoint)
    async def get_wsdl(request: Request) -> Response:
        if "wsdl" not in {k.lower() for k in request.query_params}:
            raise HTTPException(status_code=405, detail="use POST for SOAP calls")
        return Response(wsdl.read_bytes(), media_type="text/xml")

    @app.post(endpoint)
    async def soap_call(soapaction: str | None = Header(default=None)) -> Response:
        operation = (soapaction or "").strip('"').rsplit("#", 1)[-1]
        body = SOAP_RESPONSES.get(operation)
        if body is None:
            fault = (
                "<soap:Fault><faultcode>soap:Client</faultcode>"
                "<faultstring>Unknown SOAPAction</faultstring></soap:Fault>"
            )
            return Response(_soap_envelope(fault), status_code=500, media_type="text/xml")
        return Response(_soap_envelope(body), media_type="text/xml")


def _add_graphql(app: FastAPI) -> None:
    @app.post("/graphql")
    async def graphql(payload: dict[str, Any]) -> dict[str, Any]:
        query = str(payload.get("query", ""))
        if "__schema" in query:
            return {"errors": [{"message": "introspection disabled"}]}
        return {
            "data": {
                "customer": {
                    "id": "CUST000123",
                    "displayName": "Lab Customer",
                    "segment": "Retail",
                    "accounts": [
                        {
                            "id": "ACC100001",
                            "type": "SAVINGS",
                            "balance": 54210.0,
                            "currency": "INR",
                        }
                    ],
                }
            }
        }


def create_app(service: str, *, environment: str = "Prod", spec_dir: Path | None = None) -> FastAPI:
    if service not in SERVICES:
        raise ValueError(f"LABBANK_SERVICE must be one of {SERVICES}, got {service!r}")
    app = FastAPI(title=f"labbank-{service}", docs_url=None, redoc_url=None, openapi_url=None)
    headers = {**TECH_HEADERS[service], "X-Labbank-Environment": environment}

    @app.middleware("http")
    async def tech_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(headers)
        return response

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> JSONResponse:
        return JSONResponse({"service": service, "environment": environment, "status": "ok"})

    if service == "netbanking":
        _add_netbanking(app)
    elif service == "payments":
        _add_payments(app)
    elif service == "corebanking":
        _add_corebanking(app, spec_dir or Path(os.environ.get("LABBANK_SPEC_DIR", "/specs")))
    else:
        _add_graphql(app)
    return app


app = create_app(
    os.environ.get("LABBANK_SERVICE", "netbanking"),
    environment=os.environ.get("LABBANK_ENVIRONMENT", "Prod"),
)
