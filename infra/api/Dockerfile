FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.15 /uv /uvx /usr/local/bin/

ENV UV_PROJECT_ENVIRONMENT=/opt/praman/venv \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1

WORKDIR /opt/praman/backend

COPY backend/pyproject.toml backend/uv.lock ./

RUN uv sync --frozen --no-dev --no-install-project --python 3.12

COPY backend/ ./
COPY infra/risk_rules.yml /opt/praman/infra/risk_rules.yml

RUN uv sync --frozen --no-dev --python 3.12

ENV PATH="/opt/praman/venv/bin:$PATH"

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
