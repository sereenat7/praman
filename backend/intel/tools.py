"""Running the Phase 3 CLIs (wappalyzer-cli, retire, semgrep, mitmproxy2swagger,
openapi-diff, wsdl-reader-cli, syft, cdxgen, bbot) through a :class:`CommandRunner`.

Tools read their inputs from files in a private temporary directory and write
their outputs there; nothing is passed through a shell. Tests substitute a fake
runner, so every parser is exercised without the binaries installed.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from adapters.base import AdapterError, AdapterErrorCode, CommandResult, CommandRunner

# Executables provided by the praman-scanner image (infra/scanner/Dockerfile).
BBOT = "bbot"
WAPPALYZER = "wappalyzer-cli"
RETIRE = "retire"
SEMGREP = "semgrep"
MITMPROXY2SWAGGER = "mitmproxy2swagger"
OPENAPI_DIFF = "openapi-diff"
WSDL_READER = "wsdl-reader-cli"
SYFT = "syft"
CDXGEN = "cdxgen"


@dataclass
class ToolBox:
    """Runs CLIs with a fixed environment and timeout."""

    runner: CommandRunner
    timeout_seconds: float = 600.0
    env: Mapping[str, str] = field(default_factory=dict)

    async def run(
        self,
        argv: Sequence[str],
        *,
        ok_returncodes: frozenset[int] = frozenset({0}),
        timeout_seconds: float | None = None,
    ) -> CommandResult:
        result = await self.runner.run(
            list(argv),
            env=dict(self.env) if self.env else None,
            timeout_seconds=timeout_seconds or self.timeout_seconds,
        )
        if result.returncode not in ok_returncodes:
            stderr = result.stderr.decode("utf-8", "replace").strip()[-800:]
            raise AdapterError(
                AdapterErrorCode.COMMAND_FAILED,
                f"{argv[0]} exited with {result.returncode}: {stderr or '<no stderr>'}",
                adapter=argv[0],
            )
        return result

    async def run_json(
        self, argv: Sequence[str], *, ok_returncodes: frozenset[int] = frozenset({0})
    ) -> Any:
        result = await self.run(argv, ok_returncodes=ok_returncodes)
        return parse_json(result.stdout, tool=argv[0])


def parse_json(data: bytes | str, *, tool: str) -> Any:
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    try:
        return json.loads(text) if text.strip() else None
    except json.JSONDecodeError as exc:
        raise AdapterError(
            AdapterErrorCode.MALFORMED_PAYLOAD, f"{tool} produced invalid JSON: {exc}", adapter=tool
        ) from exc


def parse_json_lines(data: bytes | str, *, tool: str) -> list[Any]:
    """Parse NDJSON (one JSON value per line), ignoring blank lines."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    rows: list[Any] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise AdapterError(
                AdapterErrorCode.MALFORMED_PAYLOAD,
                f"{tool} line {number} is not JSON: {exc}",
                adapter=tool,
            ) from exc
    return rows


@contextmanager
def workdir(prefix: str = "praman-") -> Iterator[Path]:
    """A private (0700) scratch directory removed afterwards."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)
