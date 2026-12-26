"""Focused tests for ml/heldout/evaluate.py.

Small hand-computed synthetic arrays exercise every metric definition, the
zero-denominator convention, per-class/aggregate composition, and the chunked
nearest-neighbour helper (including chunking determinism and a brute-force
cross-check). No models, thresholds or datasets are involved.
"""

from __future__ import annotations

import numpy as np
import pytest

from ml.heldout.evaluate import (
    CONFUSION_LABELS,
    DEFAULT_NEAR_DUPLICATE_THRESHOLD,
    evaluate_binary,
    evaluate_heldout,
    metrics_from_counts,
    near_duplicate_summary,
    nearest_neighbour_distances,
)
from ml.heldout.evaluate import BENIGN_CLASS_NAME, OutcomeCounts

# --------------------------------------------------------------------------- #
# binary metrics
# --------------------------------------------------------------------------- #


def test_hand_computed_binary_metrics():
    # 4 benign, 6 attack; flags: benign[1] flagged (FP), attack[0,1] flagged (TP).
    is_attack = np.array([False] * 4 + [True] * 6)
    flag = np.array([False, True, False, False, True, True, False, False, False, False])
    m = evaluate_binary(is_attack, flag)

    assert (m.counts.n_benign, m.counts.n_attack) == (4, 6)
    assert (m.counts.tp, m.counts.fp, m.counts.fn, m.counts.tn) == (2, 1, 4, 3)
    assert m.counts.total == 10
    assert m.detection_rate == pytest.approx(2 / 6)
    assert m.benign_false_positive_rate == pytest.approx(1 / 4)
    assert m.benign_specificity == pytest.approx(3 / 4)
    assert m.precision == pytest.approx(2 / 3)

    cm = m.counts.confusion_matrix()
    assert cm["labels"] == list(CONFUSION_LABELS)
    assert cm["matrix"] == [[3, 1], [4, 2]]


def test_binary_metrics_length_mismatch_raises():
    with pytest.raises(ValueError):
        evaluate_binary([True, False], [True])


def test_zero_denominators_are_none_never_zero():
    # No benign rows -> FPR/specificity denominators are 0 -> None.
    m_no_benign = evaluate_binary([True, True, True], [True, False, True])
    assert m_no_benign.benign_false_positive_rate is None
    assert m_no_benign.benign_specificity is None
    assert m_no_benign.detection_rate == pytest.approx(2 / 3)
    assert m_no_benign.precision == pytest.approx(2 / 2)

    # No attack rows -> detection-rate denominator is 0 -> None.
    m_no_attack = evaluate_binary([False, False], [True, False])
    assert m_no_attack.detection_rate is None
    assert m_no_attack.benign_false_positive_rate == pytest.approx(1 / 2)

    # No flagged rows at all -> precision undefined.
    m_no_flags = evaluate_binary([True, False], [False, False])
    assert m_no_flags.precision is None
    assert m_no_flags.detection_rate == pytest.approx(0.0)


def test_empty_input_yields_zero_counts_and_none_rates():
    m = evaluate_binary([], [])
    assert m.counts.to_dict() == {
        "n_benign": 0,
        "n_attack": 0,
        "flagged_benign": 0,
        "flagged_attack": 0,
    }
    assert m.detection_rate is None
    assert m.benign_false_positive_rate is None
    assert m.precision is None


def test_binary_metrics_deterministic():
    is_attack = np.array([False, True, True, False, True])
    flag = np.array([True, True, False, False, True])
    assert evaluate_binary(is_attack, flag).to_dict() == evaluate_binary(is_attack, flag).to_dict()


def test_metrics_from_counts_aggregation():
    c = OutcomeCounts(n_benign=10, n_attack=5, flagged_benign=2, flagged_attack=4)
    m = metrics_from_counts(c)
    assert m.detection_rate == pytest.approx(4 / 5)
    assert m.benign_false_positive_rate == pytest.approx(2 / 10)
    assert m.precision == pytest.approx(4 / 6)


# --------------------------------------------------------------------------- #
# per-class / aggregate held-out evaluation
# --------------------------------------------------------------------------- #


def test_heldout_evaluation_aggregate_and_per_class():
    labels = (
        ["benign"] * 5
        + ["held_a"] * 3
        + ["held_b"] * 2
        + ["known_attack"] * 4  # permitted control rows -> excluded
    )
    # benign[0] flagged (FP); held_a[0,1] flagged; held_b[0] flagged; known rows: one flagged.
    flag = np.array(
        [True, False, False, False, False,   # benign
         True, True, False,                 # held_a
         True, False,                       # held_b
         False, True, False, False]         # known_attack (excluded from counts)
    )

    ev = evaluate_heldout(labels, flag, heldout_classes=["held_a", "held_b"], benign_class_name="benign")

    assert (ev.n_rows, ev.n_benign_rows, ev.n_heldout_rows, ev.n_excluded_rows) == (14, 5, 5, 4)

    agg = ev.aggregate
    # held-out positives = 5, flagged = 3; benign = 5, flagged = 1 (known rows don't count).
    assert agg.counts.tp == 3 and agg.counts.fp == 1
    assert agg.counts.fn == 2 and agg.counts.tn == 4
    assert agg.detection_rate == pytest.approx(3 / 5)
    assert agg.benign_false_positive_rate == pytest.approx(1 / 5)
    assert agg.precision == pytest.approx(3 / 4)

    # Per-class: held_a 2/3, held_b 1/2; benign FPR identical to aggregate (same benign set).
    assert ev.per_class["held_a"].detection_rate == pytest.approx(2 / 3)
    assert ev.per_class["held_b"].detection_rate == pytest.approx(1 / 2)
    assert ev.per_class["held_a"].benign_false_positive_rate == pytest.approx(1 / 5)
    assert ev.per_class["held_b"].benign_false_positive_rate == pytest.approx(1 / 5)


def test_heldout_evaluation_excludes_permitted_known_attacks_from_fpr():
    # One flagged known attack MUST NOT count as a benign false positive.
    labels = ["benign", "held_a", "known"]
    flag = np.array([False, True, True])
    ev = evaluate_heldout(labels, flag, heldout_classes=["held_a"], benign_class_name="benign")
    assert ev.aggregate.counts.fp == 0
    assert ev.aggregate.counts.tp == 1
    assert ev.n_excluded_rows == 1


def test_heldout_evaluation_empty_class_is_representable():
    labels = ["benign", "benign", "held_a", "held_b"]
    flag = np.array([False, True, True, False])
    ev = evaluate_heldout(labels, flag, heldout_classes=["held_a", "held_b", "never_seen"])
    assert "never_seen" not in ev.per_class  # class with zero rows -> absent, not NaN
    assert ev.per_class["held_a"].detection_rate == pytest.approx(1.0)
    assert ev.per_class["held_b"].detection_rate == pytest.approx(0.0)


def test_heldout_evaluation_empty_slice():
    ev = evaluate_heldout([], [], heldout_classes=["held_a"])
    assert ev.n_rows == 0
    assert ev.aggregate.detection_rate is None
    assert ev.per_class == {}


def test_heldout_evaluation_rejects_benign_in_heldout():
    with pytest.raises(ValueError):
        evaluate_heldout(["benign"], [True], heldout_classes=["benign"], benign_class_name="benign")


def test_heldout_evaluation_label_flag_mismatch_raises():
    with pytest.raises(ValueError):
        evaluate_heldout(["benign", "held_a"], [True], heldout_classes=["held_a"])


# --------------------------------------------------------------------------- #
# chunked nearest-neighbour distances + near-duplicate screen
# --------------------------------------------------------------------------- #


def test_nn_matches_brute_force_and_is_chunk_independent():
    rng = np.random.default_rng(11)
    reference = rng.normal(size=(40, 5))
    queries = rng.normal(size=(13, 5))

    d_chunked, i_chunked = nearest_neighbour_distances(queries, reference, k=2, chunk_size=3)
    d_whole, i_whole = nearest_neighbour_distances(queries, reference, k=2, chunk_size=10_000)

    np.testing.assert_array_equal(d_chunked, d_whole)
    np.testing.assert_array_equal(i_chunked, i_whole)

    # Brute-force euclidean cross-check for k=1.
    pairwise = np.sqrt(((queries[:, None, :] - reference[None, :, :]) ** 2).sum(axis=2))
    brute_min = pairwise.min(axis=1)
    brute_argmin = pairwise.argmin(axis=1)
    d1, i1 = nearest_neighbour_distances(queries, reference, k=1)
    np.testing.assert_allclose(d1[:, 0], brute_min, rtol=1e-12)
    np.testing.assert_array_equal(i1[:, 0], brute_argmin)


def test_nn_deterministic_across_calls():
    ref = np.array([[0.0, 0.0], [1.0, 1.0], [2.0, 2.0]])
    q = np.array([[0.5, 0.5], [5.0, 5.0]])
    a = nearest_neighbour_distances(q, ref, k=2)
    b = nearest_neighbour_distances(q, ref, k=2)
    np.testing.assert_array_equal(a[0], b[0])
    np.testing.assert_array_equal(a[1], b[1])


def test_nn_empty_queries():
    ref = np.arange(12, dtype=float).reshape(4, 3)
    d, i = nearest_neighbour_distances(np.empty((0, 3)), ref)
    assert d.shape == (0, 1) and i.shape == (0, 1)


def test_nn_validation_errors():
    ref = np.zeros((3, 4))
    with pytest.raises(ValueError, match="feature dimension mismatch"):
        nearest_neighbour_distances(np.zeros((2, 5)), ref)
    with pytest.raises(ValueError, match="at least one row"):
        nearest_neighbour_distances(np.zeros((2, 4)), np.empty((0, 4)))
    with pytest.raises(ValueError, match="exceeds"):
        nearest_neighbour_distances(np.zeros((2, 4)), np.zeros((3, 4)), k=4)


def test_near_duplicate_summary_counts_and_threshold_semantics():
    distances = np.array([0.0, 1e-7, 5e-7, 1e-6, 0.5, 2.0])
    s = near_duplicate_summary(distances, threshold=DEFAULT_NEAR_DUPLICATE_THRESHOLD)
    assert s["n_rows"] == 6
    # Strict `< threshold`: 0.0, 1e-7, 5e-7 are below 1e-6; 1e-6 itself is not.
    assert s["n_below_threshold"] == 3
    assert s["share_below_threshold"] == pytest.approx(0.5)
    assert s["metric"] == "euclidean"
    assert "feature_space" in s
    assert "note" in s  # the honest "reporting screen only" caveat is documented
    assert s["distance_quantiles"]["0.0"] == pytest.approx(0.0)
    assert s["distance_quantiles"]["1.0"] == pytest.approx(2.0)


def test_near_duplicate_summary_1d_input_and_empty():
    s_1d = near_duplicate_summary(np.array([0.0, 0.0, 0.9]))
    assert s_1d["n_below_threshold"] == 2

    s_empty = near_duplicate_summary(np.empty((0, 1)))
    assert s_empty["n_rows"] == 0
    assert s_empty["n_below_threshold"] == 0
    assert s_empty["share_below_threshold"] == 0.0
    assert all(v is None for v in s_empty["distance_quantiles"].values())


def test_near_duplicate_summary_validates_neighbour_index():
    with pytest.raises(ValueError, match="out of range"):
        near_duplicate_summary(np.zeros((3, 2)), neighbour_index=2)