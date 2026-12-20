import csv
import itertools
from pathlib import Path

import pytest

from risk.cvss import decision_points
from risk.rules import RulesError, load_rules, mission_well_being, parse_rules, ssvc_tier
from risk.types import Automatable, Exploitation, MissionWellBeing, TechnicalImpact, Tier

RULES_PATH = Path(__file__).resolve().parents[3] / "infra" / "risk_rules.yml"
FIXTURE = Path(__file__).parent / "fixtures" / "cisa_coordinator_2_0_3.csv"

_EXPLOITATION = {
    "none": Exploitation.NONE,
    "public poc": Exploitation.PUBLIC_POC,
    "active": Exploitation.ACTIVE,
}
_TIER = {"track": Tier.TRACK, "track*": Tier.TRACK_STAR, "attend": Tier.ATTEND, "act": Tier.ACT}
_MWI = {
    "low": MissionWellBeing.LOW,
    "medium": MissionWellBeing.MEDIUM,
    "high": MissionWellBeing.HIGH,
}


def _certcc_rows() -> list[
    tuple[Exploitation, Automatable, TechnicalImpact, MissionWellBeing, Tier]
]:
    lines = [ln for ln in FIXTURE.read_text().splitlines() if not ln.startswith("#")]
    rows = []
    for row in list(csv.reader(lines))[1:]:
        rows.append(
            (
                _EXPLOITATION[row[1]],
                Automatable.YES if row[2] == "yes" else Automatable.NO,
                TechnicalImpact.TOTAL if row[3] == "total" else TechnicalImpact.PARTIAL,
                _MWI[row[4]],
                _TIER[row[5]],
            )
        )
    return rows


def test_all_36_cisa_cells_match_the_cert_cc_csv() -> None:
    rules = load_rules(RULES_PATH)
    expected = _certcc_rows()
    assert len(expected) == 36
    for exploitation, automatable, impact, mwi, tier in expected:
        assert ssvc_tier(rules, exploitation, automatable, impact, mwi) is tier, (
            exploitation,
            automatable,
            impact,
            mwi,
        )


def test_rules_are_hashed_versioned_and_stable() -> None:
    first, second = load_rules(RULES_PATH), load_rules(RULES_PATH)
    assert first.sha256 == second.sha256
    assert len(first.sha256) == 64
    assert first.version == "1.0.0"
    assert first.attack_graph.hop_limit == 6
    assert str(first.attack_graph.reachability_tau) == "0.10"


def test_incomplete_or_malformed_rules_are_rejected() -> None:
    text = RULES_PATH.read_text()
    broken = text.replace('    - [Active,     "Yes", Total,   Attend, Act,     Act]\n', "")
    with pytest.raises(RulesError):
        parse_rules(broken)
    with pytest.raises(RulesError):
        parse_rules("version: 1\n")
    with pytest.raises(RulesError):
        parse_rules(
            text.replace(
                'Public PoC, "No",  Total,   Track,', 'Public PoC, "No",  Total,   Bogus,', 1
            )
        )


@pytest.mark.parametrize(
    ("prevalence", "well_being", "expected"),
    [
        (
            p,
            w,
            MissionWellBeing.HIGH
            if p == "Essential" or w == "Irreversible"
            else MissionWellBeing.LOW
            if p == "Minimal" and w == "Minimal"
            else MissionWellBeing.MEDIUM,
        )
        for p, w in itertools.product(
            ("Minimal", "Support", "Essential"), ("Minimal", "Material", "Irreversible")
        )
    ],
)
def test_mission_and_well_being_rule_on_all_nine_combinations(
    prevalence: str, well_being: str, expected: MissionWellBeing
) -> None:
    assert mission_well_being(prevalence, well_being) is expected


def test_unknown_mission_values_are_rejected_not_defaulted() -> None:
    with pytest.raises(ValueError, match="unknown mission"):
        mission_well_being("Huge", "Minimal")


def test_decision_points_from_vectors() -> None:
    auto, impact, flags = decision_points("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert (auto, impact, flags) == (Automatable.YES, TechnicalImpact.TOTAL, ())
    auto, impact, _ = decision_points("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N")
    assert (auto, impact) == (Automatable.NO, TechnicalImpact.PARTIAL)
    auto, impact, _ = decision_points(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    )
    assert (auto, impact) == (Automatable.YES, TechnicalImpact.TOTAL)
    # an explicit v4.0 supplemental Automatable metric wins
    auto, _, _ = decision_points(
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N"
    )
    assert auto is Automatable.NO


def test_missing_or_garbage_vector_takes_the_worst_case_and_says_so() -> None:
    for vector in (None, "", "not-a-vector", "CVSS:3.1/AV"):
        auto, impact, flags = decision_points(vector)
        assert (auto, impact) == (Automatable.YES, TechnicalImpact.TOTAL)
        assert flags == ("ssvc_cvss_missing",)
