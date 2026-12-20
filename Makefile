# Praman developer shortcuts. Run from the repo root.
#   make help        list targets
#
# Host ports: see infra/.env (Postgres is published on POSTGRES_HOST_PORT, default 5433 here).

SHELL := /bin/bash
COMPOSE := docker compose -f infra/docker-compose.yml -f sim/docker-compose.sim.yml
PG_PORT := $(shell grep -E '^POSTGRES_HOST_PORT=' infra/.env 2>/dev/null | cut -d= -f2)
PG_PORT := $(if $(PG_PORT),$(PG_PORT),5432)
LIVE_ENV := POSTGRES_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:$(PG_PORT)/easm \
	PRAMAN_IT_POSTGRES_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:$(PG_PORT)/easm \
	NEO4J_URI=bolt://127.0.0.1:7687 \
	OIDC_ISSUER=http://127.0.0.1:8090/labbank \
	OIDC_JWKS_URL=http://127.0.0.1:8090/labbank/jwks \
	AUTH_SSO_INTEGRATION=oidc_mock://http://127.0.0.1:8090/labbank

.PHONY: help setup up down reset ps logs migrate test lint integration verify sim-check urls \
	up-fast integration-fast verify-fast \
	scanner-build worker-up worker-logs discover-lab bbot-reconcile \
	llm-up llm-pull api ui eval ui-test

# Fast profile: everything except OWASP Dependency-Track (Hyades) and its Redpanda broker.
# 12 containers instead of 22, roughly 3-4 GB less RAM. Use `make up` when you need L3 vulnerability work.
FAST_SERVICES := postgres neo4j temporal temporal-ui \
	labbank-netbanking labbank-payments labbank-corebanking labbank-graphql \
	labbank-uat-netbanking labbank-dev-payments mock-oidc sim-webhook

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-12s %s\n", $$1, $$2}'

setup: ## One-time: create infra/.env and install backend dependencies
	@test -f infra/.env || cp infra/.env.example infra/.env
	cd backend && uv sync --all-extras

up: ## Start core infra + Mode A simulation, then migrate
	$(COMPOSE) up -d --build --wait
	@"$(MAKE)" --no-print-directory migrate

up-fast: ## Start core infra + simulation WITHOUT Dependency-Track (faster, lighter), then migrate
	$(COMPOSE) up -d --build --wait $(FAST_SERVICES)
	@"$(MAKE)" --no-print-directory migrate

down: ## Stop everything (data kept)
	$(COMPOSE) down

reset: ## Stop everything and DELETE this stack's volumes (fresh start)
	$(COMPOSE) down -v

ps: ## Container status
	$(COMPOSE) ps -a

logs: ## Follow logs, e.g. make logs s=temporal
	$(COMPOSE) logs -f $(s)

migrate: ## Apply Postgres migrations and Neo4j schema
	cd backend && $(LIVE_ENV) uv run alembic upgrade head && $(LIVE_ENV) uv run python -m db.bootstrap_graph

lint: ## ruff + mypy (strict)
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy app workers adapters db intel ml vuln tests

test: ## Unit tests (no Docker needed)
	cd backend && uv run pytest tests/unit -q

integration: ## Live integration tests against the running stack (destructive tests use a throwaway DB)
	@docker compose -f infra/docker-compose.yml exec -T postgres psql -U easm -d postgres -tc "SELECT 1 FROM pg_database WHERE datname='praman_it'" | grep -q 1 \
		|| docker compose -f infra/docker-compose.yml exec -T postgres psql -U easm -d postgres -c 'CREATE DATABASE praman_it'
	cd backend && $(LIVE_ENV) PRAMAN_IT_DISPOSABLE_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:$(PG_PORT)/praman_it uv run pytest tests/integration -v

sim-check: ## Probe the simulation: shadow APIs, auth, OIDC, webhook, adapter health
	@c() { docker run --rm --network labbank-sim curlimages/curl -s -o /dev/null -w '%{http_code}' "$$@"; }; \
	echo "shadow GET debug/ledger      (want 200): $$(c http://payments.labbank.local/payments/v2/debug/ledger/ACC123456)"; \
	echo "shadow POST refund-override  (want 200): $$(c -X POST http://payments.labbank.local/payments/v2/internal/refund-override)"; \
	echo "netbanking without token     (want 401): $$(c http://netbanking.labbank.local/netbanking/v1/accounts)"; \
	echo "OIDC discovery               (want 200): $$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/labbank/.well-known/openid-configuration)"; \
	echo "webhook sink                 (want 202): $$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:9000/siem -H 'Content-Type: application/json' -d '{"event":"sim-check"}')"
	@cd backend && $(LIVE_ENV) uv run python -c "import asyncio; from app.config import Settings; from adapters.registry import adapter_runtime; exec('async def m():\n async with adapter_runtime(Settings()) as s:\n  [print(f\"adapter {h.feed.value:18} ok={h.ok}  {h.detail}\") for h in await s.health()]'); asyncio.run(m())"

verify: lint test integration sim-check ## Everything: static checks, unit, live integration, sim probes

integration-fast: ## Integration tests that do not need Dependency-Track (pairs with up-fast)
	@docker compose -f infra/docker-compose.yml exec -T postgres psql -U easm -d postgres -tc "SELECT 1 FROM pg_database WHERE datname='praman_it'" | grep -q 1 \
		|| docker compose -f infra/docker-compose.yml exec -T postgres psql -U easm -d postgres -c 'CREATE DATABASE praman_it'
	cd backend && $(LIVE_ENV) PRAMAN_IT_DISPOSABLE_DSN=postgresql+asyncpg://easm:easm@127.0.0.1:$(PG_PORT)/praman_it uv run pytest tests/integration -v -k "not dependency_track"

verify-fast: lint test integration-fast sim-check ## verify, for a stack started with up-fast

urls: ## Print the local web UIs
	@echo "Temporal UI       http://127.0.0.1:8088"
	@echo "Neo4j Browser     http://127.0.0.1:7474   (neo4j / praman-neo4j)"
	@echo "Dependency-Track  http://127.0.0.1:8082   (first login admin / admin)"
	@echo "Mock OIDC         http://127.0.0.1:8090/labbank/.well-known/openid-configuration"
	@echo "Webhook sink      http://127.0.0.1:9000/received/siem"

# --------------------------------------------------------------------- Discovery and Phase 4 worker
WORKER := $(COMPOSE) --profile worker

scanner-build: ## Build the discovery and vulnerability worker image with scanner CLIs
	$(WORKER) build praman-worker

worker-up: ## Start the discovery worker (run `make up` first)
	$(WORKER) up -d --wait praman-worker

LLM_BASE_MODEL ?= qwen2.5:1.5b-instruct

llm-up: ## Start the private local LLM (Ollama, internal network only)
	$(WORKER) up -d --wait ollama

llm-pull: ## Download the base model and create the praman-judge model (one-time)
	$(WORKER) exec -T ollama ollama pull $(LLM_BASE_MODEL)
	$(WORKER) exec -T ollama ollama create praman-judge -f /modelfile/Modelfile

worker-logs: ## Follow the discovery worker logs
	$(WORKER) logs -f praman-worker

api: ## Run the FastAPI gateway on http://127.0.0.1:8000 (needs `make up`)
	cd backend && $(LIVE_ENV) LLM_BASE_URL=http://127.0.0.1:11434/v1 uv run uvicorn app.main:app --host 127.0.0.1 --port 8000

ui: ## Run the Next.js dashboard on http://127.0.0.1:3000 (needs `make api`)
	cd frontend && pnpm install --frozen-lockfile && pnpm dev

ui-test: ## Frontend lint, type checks and browser E2E tests (needs infra + API)
	cd frontend && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test:e2e

eval: ## Run the baseline-vs-platform benchmark and store the report (needs `make migrate`)
	cd backend && $(LIVE_ENV) uv run python -m evaluation.run --persist --out ../var/evaluation-latest.json

discover-lab: ## Run discovery and Phase 4 analysis against the simulated bank
	$(WORKER) exec -T praman-worker python -m workers.start_scan --lab

bbot-reconcile: ## Check the BBOT passive allowlist against the installed BBOT version
	$(WORKER) exec -T praman-worker sh -c 'bbot -l -rf passive > /tmp/passive.txt && python -m workers.bbot_reconcile /tmp/passive.txt'
