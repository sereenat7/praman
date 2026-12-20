"""OpenAI-compatible client for the Private-VPC LLM (vLLM / Ollama behind ``LLM_BASE_URL``).

* The base URL is re-checked against the public-LLM denylist on construction, so
  no code path can point this client at a SaaS LLM.
* Requests use ``response_format = {"type": "json_schema", ...}`` with the
  Pydantic model's schema; vLLM and Ollama both constrain decoding to it.
* The reply is validated with Pydantic. One corrective retry is made for invalid
  output; after that :class:`LlmOutputError` is raised.
* Transport failures and 429/5xx raise :class:`LlmUnavailableError`, which callers
  treat as "no verdict" (deterministic fallback), never as a verdict.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from app.config import ensure_private_llm_url

ModelT = TypeVar("ModelT", bound=BaseModel)


class LlmUnavailableError(Exception):
    """The private LLM could not be reached or is overloaded (retryable)."""


class LlmOutputError(Exception):
    """The LLM's reply did not match the required schema."""


@dataclass(frozen=True)
class LlmResult[T]:
    value: T
    model: str
    """Model id reported by the server (stored with every AI output)."""


class PrivateLlmClient:
    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        http: httpx.AsyncClient,
        api_key: str | None = None,
        timeout_seconds: float = 120.0,
    ) -> None:
        self._base = ensure_private_llm_url(base_url).rstrip("/")
        self._model = model
        self._http = http
        self._timeout = timeout_seconds
        self._headers = {"Content-Type": "application/json"}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"

    async def _complete(self, messages: list[dict[str, str]], schema: dict[str, Any],
                        name: str) -> tuple[str, str]:  # fmt: skip
        body = {
            "model": self._model,
            "messages": messages,
            "temperature": 0,
            "seed": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": name, "schema": schema, "strict": True},
            },
        }
        try:
            response = await self._http.post(
                f"{self._base}/chat/completions",
                headers=self._headers,
                json=body,
                timeout=self._timeout,
            )
        except httpx.HTTPError as exc:
            raise LlmUnavailableError(f"private LLM unreachable: {type(exc).__name__}") from exc
        if response.status_code == 429 or response.status_code >= 500:
            raise LlmUnavailableError(f"private LLM returned HTTP {response.status_code}")
        if response.status_code >= 400:
            raise LlmOutputError(f"private LLM rejected the request: HTTP {response.status_code}")
        try:
            data = response.json()
            content = data["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LlmOutputError("private LLM reply is not a chat completion") from exc
        return str(content or ""), str(data.get("model") or self._model)

    async def structured(
        self, *, system: str, user: str, schema: type[ModelT], name: str
    ) -> LlmResult[ModelT]:
        json_schema = schema.model_json_schema()
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        last_error = ""
        for _attempt in range(2):
            content, model = await self._complete(messages, json_schema, name)
            try:
                return LlmResult(value=schema.model_validate(json.loads(content)), model=model)
            except (json.JSONDecodeError, ValidationError) as exc:
                last_error = str(exc)[:500]
                messages = [
                    *messages,
                    {"role": "assistant", "content": content[:4000]},
                    {
                        "role": "user",
                        "content": "Your reply did not match the JSON schema "
                        f"({last_error}). Reply again with only valid JSON.",
                    },
                ]
        raise LlmOutputError(f"{name}: invalid output after retry: {last_error}")
