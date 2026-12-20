from ml.env_classifier import SnorkelBackend
from ml.env_features import LABELS


def test_snorkel_all_abstain_rows_return_uniform_probabilities() -> None:
    probabilities = SnorkelBackend().fit_predict_proba([[-1] * 8, [-1] * 8])

    expected = [1.0 / len(LABELS)] * len(LABELS)
    assert probabilities == [expected, expected]
