"""Allowlist reconciliation against BBOT's own ``passive`` flag."""

from __future__ import annotations

from pathlib import Path

from workers.bbot_reconcile import main, parse_module_table, reconcile

TABLE = """\
+--------------+--------+-----------------+--------------------------------+
| Module       | Type   | Needs API Key   | Description                    |
+==============+========+=================+================================+
| crt          | scan   | No              | Query crt.sh for subdomains    |
| shodan_dns   | scan   | Yes             | Query Shodan for subdomains    |
| wayback      | scan   | No              | Query archive.org's API        |
+--------------+--------+-----------------+--------------------------------+
"""


def test_parse_module_table() -> None:
    assert parse_module_table(TABLE) == {"crt", "shodan_dns", "wayback"}


def test_reconcile_flags_non_passive_allowlist_entries() -> None:
    result = reconcile(["crt", "wayback", "git_clone"], ["crt", "wayback", "shodan_dns"])
    assert not result.ok
    assert result.not_passive == ("git_clone",)
    assert result.unlisted_passive == ("shodan_dns",)
    assert reconcile(["crt"], ["crt", "wayback"]).ok


def test_main_exit_codes(tmp_path: Path) -> None:
    listing = tmp_path / "passive.txt"
    listing.write_text(TABLE, encoding="utf-8")
    # The real allowlist has many modules beyond this three-module table -> FAIL (1).
    assert main([str(listing)]) == 1
    empty = tmp_path / "empty.txt"
    empty.write_text("nothing here", encoding="utf-8")
    assert main([str(empty)]) == 2
    assert main([]) == 2
