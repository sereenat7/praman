import random
from decimal import Decimal
from typing import Any

import pytest

from risk.bia import Bia, BiaAsset, TrustLink, parse_bia
from risk.cvss import cvss_be
from risk.expected_risk import RiskFactors, expected_risk, probability, raw_display, roundup_int
from risk.graph import AttackGraph, Edge, Reach
from risk.rules import load_rules
from risk.scoring import (
    FindingInput,
    ScoreRecord,
    ScoringContext,
    graph_from_links,
    is_prod,
    score_findings,
    sort_key,
    tier_distribution,
)
from risk.types import Status, Tier
from tests.unit.test_risk_ssvc import RULES_PATH

RULES = load_rules(RULES_PATH)
D = Decimal
LOG4SHELL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
V_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
NET = "netbanking.labbank.local"
PAY = "payments.labbank.local"
DEV = "dev-web.labbank.local"
PROD = [f"prod-{i:02d}.labbank.local" for i in range(1, 19)] + [NET, PAY]  # 20 Prod assets


def _bia(*, dev_pay_link: str | None = None) -> Bia:
    assets = [
        BiaAsset(
            fqdn=NET, mission_prevalence="Essential", well_being="Material", cr="M", ir="M", ar="M"
        ),
        BiaAsset(
            fqdn=PAY, mission_prevalence="Essential", well_being="Material", cr="M", ir="M", ar="M"
        ),
        BiaAsset(
            fqdn=DEV, mission_prevalence="Minimal", well_being="Minimal", cr="M", ir="M", ar="M"
        ),
    ] + [
        BiaAsset(
            fqdn=n, mission_prevalence="Support", well_being="Material", cr="M", ir="M", ar="M"
        )
        for n in PROD
        if n not in {NET, PAY}
    ]
    links = [
        TrustLink(src=NET, dst=n, kind="shared-db", confidence=D("1.0"), evidence="shared database")
        for n in PROD[:4]  # netbanking reaches 4 other Prod assets + itself = 5 of 20
    ]
    if dev_pay_link:
        links.append(
            TrustLink(
                src=DEV,
                dst=PAY,
                kind="shared-credentials",
                confidence=D(dev_pay_link),
                evidence="dev shares DB credentials with prod payments",
            )
        )
    return Bia(version="bia-test-1", assets=tuple(assets), trust_links=tuple(links))


def _ctx(*, dev_pay_link: str | None = None) -> ScoringContext:
    bia = _bia(dev_pay_link=dev_pay_link)
    facing: dict[str, bool | None] = {name: False for name in PROD}
    facing[NET] = True
    facing[DEV] = True
    graph = graph_from_links(facing, bia.trust_links, facing)
    return ScoringContext(
        rules=RULES, bia=bia, graph=graph, internet_facing=facing, prod_assets=frozenset(PROD)
    )


def _cve(ref: str, asset: str, **kw: Any) -> FindingInput:
    base = dict(kind="CVE", identifier="CVE-2021-44228", asset=asset, cvss_vector=LOG4SHELL)
    return FindingInput(ref=ref, **{**base, **kw})


def _one(finding: FindingInput, ctx: ScoringContext) -> ScoreRecord:
    return score_findings(ctx, [finding])[0]


# --- Risk Scoring.md section 8 worked examples ---------------------------------------------
def test_example_a_log4shell_kev_on_prod_internet_facing() -> None:
    record = score_findings(_ctx(), [_cve("a", NET, in_kev=True)])[0]
    assert record.tier is Tier.ACT
    assert record.expected_risk == D(25)
    assert (record.shown_risk, record.raw_display) == (25, "25.000000")
    assert record.b_blast == D("0.25")


def test_example_b_ai_discount_is_flagged_and_undiscounted_value_kept() -> None:
    record = score_findings(_ctx(), [_cve("b", NET, in_kev=True, ai_applicability=D("0.20"))])[0]
    assert record.tier is Tier.ACT  # the LLM never changes the tier
    assert (record.shown_risk, record.raw_display) == (5, "5.000000")
    assert record.expected_risk_without_ai == D(25)
    assert "ai_discounted" in record.flags


def test_example_c_human_accepted_vex_suppresses() -> None:
    record = score_findings(
        _ctx(), [_cve("c", NET, in_kev=True, vex_state="not_affected", vex_accepted=True)]
    )[0]
    assert (record.status, record.tier, record.expected_risk, record.shown_risk) == (
        Status.SUPPRESSED,
        None,
        D(0),
        0,
    )
    assert record.p_reach == D(0)


def test_an_unaccepted_vex_draft_changes_nothing() -> None:
    record = score_findings(
        _ctx(), [_cve("c2", NET, in_kev=True, vex_state="not_affected", vex_accepted=False)]
    )[0]
    assert record.status is Status.OPEN
    assert record.expected_risk == D(25)


def test_accepted_vex_fixed_is_resolved() -> None:
    record = score_findings(
        _ctx(), [_cve("c3", NET, in_kev=True, vex_state="fixed", vex_accepted=True)]
    )[0]
    assert record.status is Status.RESOLVED
    assert record.expected_risk == D(0)


def test_example_d_low_epss_high_cvss() -> None:
    record = score_findings(
        _ctx(), [_cve("d", NET, epss=D("0.00200"), cvss_vector=V_98, cvss_base=D("9.8"))]
    )[0]
    assert record.tier is Tier.ATTEND
    assert record.cvss_be == D("9.8")
    assert record.expected_risk == D("0.049")
    assert (record.shown_risk, record.raw_display) == (1, "0.049000")


def test_example_e_kev_on_dev_host_without_prod_path() -> None:
    record = score_findings(_ctx(), [_cve("e", DEV, in_kev=True)])[0]
    assert record.tier is Tier.ATTEND
    assert record.expected_risk == D(0)
    assert record.shown_risk == 0
    assert "no_prod_reach" in record.flags


def test_example_f_dev_with_trust_link_to_prod_payments() -> None:
    record = score_findings(_ctx(dev_pay_link="0.6"), [_cve("f", DEV, in_kev=True)])[0]
    assert record.tier is Tier.ACT
    assert record.expected_risk == D(5)
    assert record.shown_risk == 5
    assert PAY in record.targets
    assert [s.kind for s in record.attack_path] == ["shared-credentials"]
    assert "dev shares DB credentials" in record.attack_path[0].evidence


def test_ordering_kev_internet_prod_above_isolated_dev() -> None:
    ordered = score_findings(_ctx(), [_cve("e", DEV, in_kev=True), _cve("a", NET, in_kev=True)])
    assert [r.finding_ref for r in ordered] == ["a", "e"]


def test_scoring_is_deterministic_and_input_order_independent() -> None:
    findings = [
        _cve(f"f{i}", n, in_kev=i % 2 == 0, epss=D("0.01") * i)
        for i, n in enumerate([NET, DEV, PAY, NET, DEV, PAY], start=1)
    ]
    reference = score_findings(_ctx(), findings)
    for seed in range(5):
        shuffled = findings[:]
        random.Random(seed).shuffle(shuffled)  # noqa: S311 - deterministic test shuffle
        assert score_findings(_ctx(), shuffled) == reference


# --- factors, flags and edge cases ---------------------------------------------------------
def test_kev_forces_p_threat_one_and_missing_epss_is_flagged() -> None:
    kev = score_findings(_ctx(), [_cve("k", NET, in_kev=True, epss=D("0.001"))])[0]
    assert kev.p_threat == D(1)
    missing = score_findings(_ctx(), [_cve("m", NET)])[0]
    assert missing.p_threat == D(1)
    assert "epss_missing" in missing.flags


def test_missing_bia_takes_worst_case_and_flags() -> None:
    ctx = ScoringContext(
        rules=RULES,
        bia=Bia(version="none"),
        graph=_ctx().graph,
        internet_facing=_ctx().internet_facing,
        prod_assets=frozenset(PROD),
    )
    record = score_findings(ctx, [_cve("x", NET, in_kev=True)])[0]
    assert "bia_missing" in record.flags
    assert record.mission_well_being is not None
    assert record.mission_well_being.value == "High"


def test_empty_prod_inventory_is_flagged_not_zero() -> None:
    ctx = ScoringContext(
        rules=RULES,
        bia=_bia(),
        graph=_ctx().graph,
        internet_facing=_ctx().internet_facing,
        prod_assets=frozenset(),
    )
    record = score_findings(ctx, [_cve("p", NET, in_kev=True)])[0]
    assert record.b_blast == D(1)
    assert "prod_inventory_empty" in record.flags


def test_unknown_exposure_assumes_open() -> None:
    record = score_findings(_ctx(), [_cve("u", "unknown.labbank.local", in_kev=True)])[0]
    assert record.exposure == D(1)
    assert "exposure_unknown" in record.flags


def test_internal_asset_exposure_comes_from_the_attack_graph() -> None:
    record = score_findings(_ctx(), [_cve("i", PROD[0], in_kev=True)])[0]
    assert record.exposure == D(1)  # reached from internet-facing netbanking via a trust link
    isolated = score_findings(_ctx(), [_cve("i2", PROD[10], in_kev=True)])[0]
    assert isolated.exposure == D(0)
    assert isolated.expected_risk == D(0)


def test_leads_are_never_scored() -> None:
    lead = FindingInput(ref="lead", kind="LEAD_THREAT_INTEL", identifier="x", asset=NET)
    with pytest.raises(ValueError, match="never scored"):
        score_findings(_ctx(), [lead])
    flagged = _cve("l2", NET, flags=("LEAD_UNCORROBORATED",))
    with pytest.raises(ValueError, match="never scored"):
        score_findings(_ctx(), [flagged])


def test_non_cve_mapping_and_policy_findings() -> None:
    mal = score_findings(
        _ctx(),
        [FindingInput(ref="m", kind="MALICIOUS_PACKAGE", identifier="MAL-2026-0001", asset=NET)],
    )[0]
    assert (mal.p_threat, mal.cvss_be) == (D(1), D("10.0"))
    assert mal.tier is Tier.ACT
    header = score_findings(
        _ctx(),
        [
            FindingInput(
                ref="h", kind="MISCONFIG", asset=NET, identifier="missing-content-security-policy"
            )
        ],
    )[0]
    assert header.cvss_be == D("4.0")
    assert header.tier in {Tier.TRACK, Tier.TRACK_STAR}
    guard = score_findings(
        _ctx(),
        [
            FindingInput(
                ref="g",
                kind="GUARDDOG_HEURISTIC",
                asset=NET,
                identifier="rule",
                confidence=D("0.55"),
            )
        ],
    )[0]
    assert guard.p_threat == D("0.55")
    lic = score_findings(
        _ctx(), [FindingInput(ref="l", kind="LICENSE_VIOLATION", asset=NET, identifier="copyleft")]
    )[0]
    assert lic.tier is None
    assert lic.shown_risk == 0
    assert "not_scored" in lic.flags


def test_tier_distribution_counts_open_and_closed() -> None:
    records = score_findings(
        _ctx(),
        [
            _cve("a", NET, in_kev=True),
            _cve("c", NET, in_kev=True, vex_state="not_affected", vex_accepted=True),
            _cve("e", DEV, in_kev=True),
        ],
    )
    assert tier_distribution(records) == {
        "Act": 1,
        "Attend": 1,
        "Track*": 0,
        "Track": 0,
        "Suppressed": 1,
        "Resolved": 0,
    }
    assert sort_key(records[-1])[0] == 1  # suppressed sorts last


def test_prod_membership_rule() -> None:
    floor = D("0.60")
    assert is_prod("Prod", D("0.9"), ["Prod", "UAT"], floor)
    assert is_prod("UAT", D("0.5"), ["UAT", "Prod"], floor)
    assert not is_prod("UAT", D("0.9"), ["UAT", "Prod"], floor)
    assert not is_prod("Dev", D("0.5"), ["Dev", "UAT", "Prod"], floor)


# --- CVSS-BE -------------------------------------------------------------------------------
def test_cvss_v4_and_v3_scores_match_the_reference_calculator() -> None:
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert cvss_be(v4, None, {"CR": "H", "IR": "H", "AR": "H"}).score == D("9.3")
    assert cvss_be(v4, None, {"CR": "L", "IR": "L", "AR": "L"}).score == D("8.9")
    assert cvss_be(LOG4SHELL, None, {"CR": "H", "IR": "H", "AR": "H"}).score == D("10.0")
    assert cvss_be(V_98, None, {"CR": "M", "IR": "M", "AR": "M"}).score == D("9.8")


def test_cvss_fallbacks_are_flagged() -> None:
    v3 = cvss_be(LOG4SHELL, None, {"CR": "H", "IR": "H", "AR": "H"})
    assert "cvss_v3_fallback" in v3.flags
    no_bia = cvss_be(LOG4SHELL, D("10.0"), None)
    assert "cvss_env_missing" in no_bia.flags
    base_only = cvss_be(None, D("7.5"), None)
    assert (base_only.score, base_only.flags) == (D("7.5"), ("cvss_env_missing",))
    nothing = cvss_be(None, None, None)
    assert (nothing.score, nothing.flags) == (D("10.0"), ("cvss_missing",))
    assert cvss_be("garbage", None, None).flags == ("cvss_missing",)


# --- attack graph --------------------------------------------------------------------------
def _reach(
    graph: AttackGraph,
    entries: dict[str, Decimal],
    *,
    hop: int = 6,
    exact: int = 14,
) -> Reach:
    return graph.reach(entries, hop_limit=hop, exact_limit=exact)


def test_frigault_example_gives_0_204() -> None:
    graph = AttackGraph.build("ABC", [Edge("A", "C"), Edge("B", "C")], node_p={"C": D("0.4")})
    result = _reach(graph, {"A": D("0.3"), "B": D("0.3")})
    assert result.exact
    assert result.probabilities["C"] == D("0.204")


def test_and_group_requires_every_precondition() -> None:
    graph = AttackGraph.build(
        "ABC", [Edge("A", "C", group="g"), Edge("B", "C", group="g")], node_p={"C": D("0.4")}
    )
    result = _reach(graph, {"A": D("0.3"), "B": D("0.3")})
    assert result.probabilities["C"] == D("0.3") * D("0.3") * D("0.4")


def test_shared_ancestor_is_exact_not_double_counted() -> None:
    # S -> A (0.5), S -> B (0.5), A -> T (1), B -> T (1): T reached iff A or B.
    # Naive noisy-OR over path products also gives 0.75 here; add a shared first hop:
    # E -> S (0.5), S -> A (1), S -> B (1), A -> T (1), B -> T (1): T iff E->S, so exactly 0.5.
    graph = AttackGraph.build(
        "ESABT",
        [Edge("E", "S", D("0.5")), Edge("S", "A"), Edge("S", "B"), Edge("A", "T"), Edge("B", "T")],
    )
    assert _reach(graph, {"E": D(1)}).probabilities["T"] == D("0.5")


def test_cycles_and_hop_limit() -> None:
    cyc = AttackGraph.build("ABC", [Edge("A", "B"), Edge("B", "C"), Edge("C", "A")])
    assert _reach(cyc, {"A": D(1)}).probabilities["C"] == D(1)
    chain = AttackGraph.build("ABCD", [Edge("A", "B"), Edge("B", "C"), Edge("C", "D")])
    assert _reach(chain, {"A": D(1)}, hop=2).probabilities["D"] == D(0)
    assert _reach(chain, {"A": D(1)}, hop=3).probabilities["D"] == D(1)


def test_too_uncertain_graph_falls_back_to_a_lower_bound() -> None:
    edges = [
        Edge("A", "B", D("0.5")),
        Edge("A", "C", D("0.5")),
        Edge("B", "D", D("0.5")),
        Edge("C", "D", D("0.5")),
    ]
    graph = AttackGraph.build("ABCD", edges)
    exact = _reach(graph, {"A": D(1)}, exact=14)
    bound = _reach(graph, {"A": D(1)}, exact=2)
    assert exact.exact
    assert not bound.exact
    assert bound.probabilities["D"] == D("0.25") <= exact.probabilities["D"]
    assert exact.probabilities["D"] == D("0.4375")


def test_best_path_is_the_most_probable() -> None:
    graph = AttackGraph.build(
        "ABC", [Edge("A", "B", D("0.9")), Edge("B", "C", D("0.9")), Edge("A", "C", D("0.5"))]
    )
    assert [e.dst for e in graph.best_path("A", "C", hop_limit=6)] == ["B", "C"]
    assert graph.best_path("A", "A", hop_limit=6) == ()


# --- precision and validation --------------------------------------------------------------
@pytest.mark.parametrize(
    ("value", "expected"), [("0.049", 1), ("25.0", 25), ("81.40001", 82), ("0", 0), ("0.000001", 1)]
)
def test_roundup_int(value: str, expected: int) -> None:
    assert roundup_int(D(value)) == expected


def test_raw_display_keeps_six_decimals() -> None:
    assert raw_display(D("25")) == "25.000000"
    assert raw_display(D("0.049")) == "0.049000"


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-0.1", "1.5"])
def test_invalid_probabilities_are_rejected_never_clamped(bad: str) -> None:
    with pytest.raises(ValueError, match="must be within"):
        probability(D(bad), "EPSS")


def test_expected_risk_uses_exact_decimals() -> None:
    factors = RiskFactors(
        p_threat=D("0.1"),
        exposure=D("0.1"),
        ai_applicability=D("1"),
        cvss_be=D("10"),
        b_blast=D("0.1"),
    )
    assert expected_risk(factors) == D("0.1")  # 100 x 0.1 x 0.1 x 1 x 0.1, no float error
    with pytest.raises(ValueError, match="CVSS_BE"):
        expected_risk(
            RiskFactors(
                p_threat=D("0.1"),
                exposure=D(1),
                ai_applicability=D(1),
                cvss_be=D("11"),
                b_blast=D(1),
            )
        )


def test_bia_parses_exact_decimals_and_trust_links() -> None:
    bia = parse_bia(
        '{"version":"v1","assets":[{"fqdn":"A.example","mission_prevalence":"Essential",'
        '"well_being":"Minimal","cr":"H","ir":"M","ar":"L"}],'
        '"trust_links":[{"src":"a.example","dst":"b.example","kind":"sso","confidence":0.6,'
        '"evidence":"shared IdP"}]}'
    )
    assert bia.asset("a.example") is not None
    assert bia.trust_links[0].confidence == D("0.6")
    with pytest.raises(ValueError, match="confidence"):
        parse_bia(
            '{"version":"v1","trust_links":[{"src":"a","dst":"b","kind":"x",'
            '"confidence":1.5,"evidence":"e"}]}'
        )
