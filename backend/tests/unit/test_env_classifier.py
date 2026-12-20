from ml.env_classifier import SnorkelBackend
from ml.env_features import LABELS


def test_snorkel_all_abstain_rows_return_uniform_probabilities() -> None:
    probabilities = SnorkelBackend().fit_predict_proba([[-1] * 8, [-1] * 8])

    expected = [1.0 / len(LABELS)] * len(LABELS)
    assert probabilities == [expected, expected]


def test_llm_top_two_never_repeats_the_same_label() -> None:
    from ml.env_classifier import _llm_top2

    others = {"Sandbox": 0.5, "Prod": 0.4, "Dev": 0.1}
    assert _llm_top2("Sandbox", 0.95, others) == (("Sandbox", 0.95), ("Prod", 0.4))
    assert _llm_top2("Dev", 0.9, others) == (("Dev", 0.9), ("Sandbox", 0.5))
    assert _llm_top2("Prod", 0.9, {"Prod": 1.0}) == (("Prod", 0.9),)
