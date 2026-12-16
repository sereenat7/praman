"""Reconcile ``bbot.passive_module_allowlist`` with BBOT's own passive flag.

Phase 1 left one check for the scanner image: every module praman allow-lists
for au.bank.in must be one that the installed BBOT itself flags ``passive``.
Run inside the scanner image::

    bbot -l -rf passive > /tmp/passive.txt
    python -m workers.bbot_reconcile /tmp/passive.txt

Exit status 1 lists allow-listed modules BBOT does not consider passive (they
must be removed from ``infra/target_policy.yml``); passive modules not on the
allowlist are reported for information only (deny-by-default keeps them off).
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from app.config import get_settings
from workers.policy_gate import load_target_policy

_ROW = re.compile(r"^\|\s*([a-z0-9_]+)\s*\|")


def parse_module_table(text: str) -> set[str]:
    """Module names from ``bbot -l`` table output (first column)."""
    names: set[str] = set()
    for line in text.splitlines():
        match = _ROW.match(line.strip())
        if match and match.group(1) != "module":
            names.add(match.group(1))
    return names


@dataclass(frozen=True)
class Reconciliation:
    not_passive: tuple[str, ...]
    """Allow-listed but not flagged passive by BBOT: must be removed."""
    unlisted_passive: tuple[str, ...]
    """Flagged passive by BBOT but not allow-listed: denied by default."""

    @property
    def ok(self) -> bool:
        return not self.not_passive


def reconcile(allowlist: Iterable[str], passive_modules: Iterable[str]) -> Reconciliation:
    allowed, passive = set(allowlist), set(passive_modules)
    return Reconciliation(
        not_passive=tuple(sorted(allowed - passive)),
        unlisted_passive=tuple(sorted(passive - allowed)),
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m workers.bbot_reconcile <output of 'bbot -l -rf passive'>")
        return 2
    passive = parse_module_table(Path(args[0]).read_text(encoding="utf-8"))
    if not passive:
        print("no modules parsed from the BBOT listing; is it 'bbot -l -rf passive' output?")
        return 2
    policy = load_target_policy(get_settings().target_policy_path).policy
    result = reconcile(policy.bbot.passive_module_allowlist, passive)
    allowlist = policy.bbot.passive_module_allowlist
    print(f"BBOT passive modules: {len(passive)}; allow-listed: {len(allowlist)}")
    for name in result.not_passive:
        print(f"REMOVE  {name}: allow-listed but not flagged passive by this BBOT version")
    for name in result.unlisted_passive:
        print(f"info    {name}: passive in BBOT, not allow-listed (denied by default)")
    print("OK" if result.ok else "FAIL: update bbot.passive_module_allowlist")
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
