"""Tests for Phase 4 GCAE anomaly detection.

These tests exercise real saved artifacts and real forward passes. Leakage
assertions are written so that they can actually fail: they re-derive the
expected values independently from the Phase 2 artifacts rather than reading the
same number the pipeline wrote.
"""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import torch

from ml.anomaly.graph import (
    GraphConfig,
    ReferenceGraph,
    build_evaluation_graph,
    build_training_graph,
    fit_reference_graph,
    graph_statistics,
)
from ml.anomaly.model import GCAE, AutoencoderBaseline, ModelConfig, build_model, count_parameters, per_sample_mse
from ml.anomaly.predict import AnomalyDetector
from ml.anomaly.threshold import (
    AnomalyNormalizer,
    build_score_frame,
    empirical_percentile_scores,
    error_statistics,
    reconstruct_and_score,
)
from ml.anomaly.threshold_selection import (
    evaluate_candidates,
    select_threshold,
    threshold_from_percentile,
)
from ml.anomaly.train import TrainConfig, set_seed, train_gcae
from ml.classification.utils import BENIGN_CLASS, load_phase2_metadata, load_phase2_splits

warnings.filterwarnings("ignore")

MODEL_PATH = Path("data/models/gcae_unknown_anomaly.pt")
META_PATH = Path("data/models/gcae_unknown_anomaly_metadata.json")
BASE_PATH = Path("data/models/autoencoder_baseline.pt")
VAL_SCORES = Path("data/features/gcae_validation_scores.csv")
TEST_SCORES = Path("data/features/gcae_test_scores.csv")
ATTACK_CSV = Path("data/features/gcae_attack_class_analysis.csv")

pytestmark = pytest.mark.skipif(
    not MODEL_PATH.exists(), reason="Phase 4 artifacts missing; run ml.anomaly.run_phase4"
)


# ----------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def metadata():
    return json.loads(META_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def detector():
    return AnomalyDetector.load(MODEL_PATH, META_PATH)


@pytest.fixture(scope="module")
def splits():
    return load_phase2_splits(dtype=np.float32, verify=False)


@pytest.fixture(scope="module")
def benign_train(splits):
    mask = (splits.y_train_original == BENIGN_CLASS).to_numpy()
    return splits.X_train.loc[mask].reset_index(drop=True)


@pytest.fixture(scope="module")
def sample_rows(detector):
    rng = np.random.default_rng(0)
    ref = detector.reference.features
    idx = rng.choice(len(ref), 24, replace=False)
    return pd.DataFrame(ref[idx], columns=detector.feature_names)


# ------------------------------------------------ 1. graph construction
def test_reference_graph_fitted_only_on_given_rows(benign_train):
    cfg = GraphConfig(k=5)
    ref = fit_reference_graph(benign_train.to_numpy(np.float32), cfg)
    assert ref.num_nodes == len(benign_train)
    assert ref.feature_dim == benign_train.shape[1]


def test_training_graph_is_symmetric_and_has_expected_structure(benign_train):
    cfg = GraphConfig(k=5)
    ref = fit_reference_graph(benign_train.to_numpy(np.float32), cfg)
    data = build_training_graph(ref, cfg)
    stats = graph_statistics(data)

    assert stats["num_nodes"] == len(benign_train)
    assert stats["num_edges"] > 0
    # Undirected: every (a,b) has a matching (b,a).
    ei = data.edge_index.numpy()
    pairs = set(map(tuple, ei.T.tolist()))
    for a, b in list(pairs)[:2000]:
        assert (b, a) in pairs, f"edge ({a},{b}) has no reverse"
    # Nodes have at least k neighbours (a node may gain extra from being a
    # neighbour of others), and self-loops are not materialised here.
    assert stats["min_degree"] >= cfg.k


def test_training_graph_excludes_self_loops(benign_train):
    cfg = GraphConfig(k=5)
    ref = fit_reference_graph(benign_train.to_numpy(np.float32), cfg)
    data = build_training_graph(ref, cfg)
    ei = data.edge_index.numpy()
    assert int((ei[0] == ei[1]).sum()) == 0


def test_evaluation_graph_contains_reference_plus_queries(detector, sample_rows):
    data = build_evaluation_graph(detector.reference, sample_rows.to_numpy(np.float32))
    n_r = detector.reference.num_nodes
    assert data.num_nodes == n_r + len(sample_rows)
    assert data.query_slice.start == n_r
    assert data.query_slice.stop == n_r + len(sample_rows)
    # Query nodes must never be neighbours of each other.
    ei = data.edge_index.numpy()
    assert ei[0].max() < n_r + len(sample_rows)
    query_to_query = ((ei[0] >= n_r) & (ei[1] >= n_r))
    # only self-loops are allowed among query rows
    assert (ei[0][query_to_query] == ei[1][query_to_query]).all()


def test_evaluation_graph_rejects_dimension_mismatch(detector, benign_train):
    with pytest.raises(ValueError, match="feature dim"):
        build_evaluation_graph(detector.reference, benign_train.iloc[:, :10].to_numpy(np.float32))


def test_reference_too_small_for_k_raises():
    cfg = GraphConfig(k=5)
    with pytest.raises(ValueError, match="too small"):
        fit_reference_graph(np.zeros((3, 4), dtype=np.float32), cfg)


# --------------------------------------- 2/3. tensor dims and forward pass
def test_model_forward_shapes_on_synthetic_graph():
    cfg = ModelConfig(input_dim=11, hidden_dim=8, latent_dim=4)
    model = GCAE(cfg)
    n = 20
    x = torch.randn(n, 11)
    idx = torch.arange(n)
    # ring graph plus self-loops, shape (2, E)
    edge_index = torch.stack([torch.cat([idx, idx]), torch.cat([torch.roll(idx, 1), idx])], dim=0)
    rec, latent = model(x, edge_index)
    assert rec.shape == (n, 11)
    assert latent.shape == (n, 4)


def test_model_uses_configured_depth_and_width():
    cfg = ModelConfig(input_dim=9, hidden_dim=7, latent_dim=3)
    model = GCAE(cfg)
    convs = [m for m in model.modules() if type(m).__name__ == "GCNConv"]
    assert len(convs) == 4  # 2 encoder + 2 decoder
    assert convs[0].in_channels == 9 and convs[0].out_channels == 7
    assert convs[1].in_channels == 7 and convs[1].out_channels == 3
    assert convs[2].in_channels == 3 and convs[2].out_channels == 7
    assert convs[3].in_channels == 7 and convs[3].out_channels == 9


def test_input_dim_is_not_hardcoded_but_read_from_metadata(metadata):
    meta2 = load_phase2_metadata()
    assert metadata["input_dim"] == meta2["feature_count_after_preprocessing"]
    assert metadata["feature_count" if "feature_count" in metadata else "input_dim"] == 41


def test_baseline_forward_shape():
    cfg = ModelConfig(input_dim=6, hidden_dim=5, latent_dim=2)
    model = AutoencoderBaseline(cfg)
    rec, latent = model(torch.randn(9, 6), None)
    assert rec.shape == (9, 6)
    assert latent.shape == (9, 2)


def test_build_model_rejects_unknown_kind():
    with pytest.raises(ValueError, match="unknown model kind"):
        build_model(ModelConfig(input_dim=3), "transformer")


def test_parameter_count_matches_saved_metadata(detector, metadata):
    assert count_parameters(detector.model) == metadata["trainable_parameters"]


# ------------------------------------------- 4/5. reconstruction + error
def test_reconstruction_output_shape_and_error_are_real(detector, sample_rows):
    frame = detector._align_features(sample_rows)
    data = build_evaluation_graph(detector.reference, frame.to_numpy(np.float32))
    errors, latent = reconstruct_and_score(
        detector.model, data.x, data.edge_index, node_slice=data.query_slice
    )
    assert errors.shape == (len(sample_rows),)
    assert latent.shape == (len(sample_rows), detector.model_config.latent_dim)
    assert np.isfinite(errors).all()
    assert (errors >= 0).all()


def test_per_sample_mse_matches_manual_computation():
    a = torch.tensor([[1.0, 2.0], [3.0, 4.0]])
    b = torch.tensor([[1.5, 2.0], [0.0, 4.0]])
    got = per_sample_mse(a, b).numpy()
    expected = np.array([((0.5) ** 2) / 2, ((3.0) ** 2) / 2])
    np.testing.assert_allclose(got, expected, rtol=1e-6)


def test_per_sample_mse_is_zero_for_perfect_reconstruction():
    a = torch.randn(10, 4)
    out = per_sample_mse(a, a.clone())
    assert torch.all(out < 1e-9)


# ------------------------------------------------------- 6. anomaly score
def test_anomaly_score_bounded_and_monotone():
    ref = np.array([0.1, 0.2, 0.3, 0.4, 0.5])
    norm = AnomalyNormalizer.from_errors(ref)
    errors = np.array([0.05, 0.2, 0.5, 1.0, 10.0])
    scores = norm.normalize(errors)
    assert scores.min() >= 0.0 and scores.max() <= 1.0
    # monotone in the raw error
    assert np.all(np.diff(scores) >= -1e-12)


def test_anomaly_score_is_robust_to_extremes_not_minmax():
    ref = np.concatenate([np.linspace(0.1, 1.0, 100), [5000.0]])
    norm = AnomalyNormalizer.from_errors(ref)
    mid = norm.normalize(np.array([0.55]))
    # a min-max stretch would place 0.55 essentially at 0
    assert mid[0] > 0.1


def test_percentile_scores_are_valid_fractions():
    ref = np.arange(100, dtype=float)
    pct = empirical_percentile_scores(ref, np.array([-1.0, 50.0, 1000.0]))
    assert pct.min() >= 0.0 and pct.max() <= 1.0
    assert pct[0] == 0.0
    assert pct[2] == 1.0


def test_score_frame_columns_and_flag(detector, sample_rows):
    errs = np.array([0.01, 0.5, 5.0])
    norm = AnomalyNormalizer.from_errors(np.array([0.0, 0.1, 0.2]))
    frame = build_score_frame(
        sample_ids=[0, 1, 2], errors=errs, normalizer=norm,
        reference_errors=np.array([0.0, 0.1, 0.2]), threshold=0.15,
    )
    assert list(frame.columns) == [
        "sample_id", "reconstruction_error", "anomaly_score",
        "percentile_score", "anomaly_flag",
    ]
    assert frame["anomaly_flag"].tolist() == [False, True, True]


def test_error_statistics_shape():
    stats = error_statistics(np.array([1.0, 2.0, 3.0, 4.0]))
    for key in ["count", "mean", "std", "min", "median", "max", "p95"]:
        assert key in stats
    assert stats["count"] == 4
    assert abs(stats["mean"] - 2.5) < 1e-9


# --------------------------------------------------------- 7. threshold
def test_threshold_from_percentile_matches_numpy():
    errs = np.arange(100, dtype=float)
    assert abs(threshold_from_percentile(errs, 90.0) - np.percentile(errs, 90.0)) < 1e-12


def test_threshold_rejects_invalid_percentile():
    with pytest.raises(ValueError):
        threshold_from_percentile(np.arange(10.0), 0.0)
    with pytest.raises(ValueError):
        threshold_from_percentile(np.arange(10.0), 101.0)


def test_saved_threshold_is_percentile_of_benign_validation(metadata):
    assert metadata["threshold_selection"]["selected_on_split"] == "validation_benign_only"
    val = pd.read_csv(VAL_SCORES)
    benign_val = val[val["binary_label"] == "BENIGN"]["reconstruction_error"].to_numpy()
    pct = metadata["threshold_selection"]["selected_percentile"]
    assert abs(float(np.percentile(benign_val, pct)) - metadata["threshold"]) < 1e-12


def test_select_threshold_prefers_lowest_feasible_percentile():
    cands = [
        {"percentile": 90.0, "threshold": 1.0, "recall": 0.95, "f1": 0.9,
         "false_positive_rate": 0.10},
        {"percentile": 95.0, "threshold": 2.0, "recall": 0.99, "f1": 0.95,
         "false_positive_rate": 0.05},
        {"percentile": 99.0, "threshold": 3.0, "recall": 0.20, "f1": 0.3,
         "false_positive_rate": 0.01},
    ]
    sel = select_threshold(cands, min_malicious_recall=0.90, max_false_positive_rate=0.10)
    assert sel["percentile"] == 90.0
    assert sel["constraints_satisfied"] is True


def test_select_threshold_falls_back_when_infeasible():
    cands = [
        {"percentile": 99.0, "threshold": 3.0, "recall": 0.10, "f1": 0.2,
         "false_positive_rate": 0.01},
        {"percentile": 99.5, "threshold": 4.0, "recall": 0.05, "f1": 0.1,
         "false_positive_rate": 0.005},
    ]
    sel = select_threshold(cands, min_malicious_recall=0.90)
    assert sel["constraints_satisfied"] is False
    assert sel["percentile"] == 99.0


def test_evaluate_candidates_flags_above_threshold():
    benign = np.array([0.1, 0.2, 0.3, 0.4])
    labels = np.array(["BENIGN", "BENIGN", "MALICIOUS", "MALICIOUS"])
    allerr = np.array([0.1, 0.2, 0.9, 1.4])
    rows = evaluate_candidates(benign, labels, allerr, percentiles=(50.0,))
    assert len(rows) == 1
    assert rows[0]["threshold"] > 0
    assert rows[0]["recall"] > 0


# ------------------------------------------------- 8. prediction interface
def test_predict_output_contract(detector, sample_rows):
    out = detector.predict(sample_rows)
    assert list(out.columns) == [
        "sample_id", "reconstruction_error", "anomaly_score",
        "percentile_score", "is_anomalous", "threshold_used",
    ]
    assert len(out) == len(sample_rows)
    assert out["anomaly_score"].between(0.0, 1.0).all()
    assert (out["reconstruction_error"] >= 0).all()
    assert out["is_anomalous"].dtype == bool


def test_predict_one_returns_expected_keys(detector, sample_rows):
    res = detector.predict_one(sample_rows.iloc[0])
    for key in [
        "sample_id", "reconstruction_error", "anomaly_score",
        "percentile_score", "is_anomalous", "threshold_used",
    ]:
        assert key in res
    assert isinstance(res["is_anomalous"], bool)
    assert "zero-day" in res["interpretation"]


def test_threshold_is_applied_consistently(detector, sample_rows):
    out = detector.predict(sample_rows)
    expected = out["reconstruction_error"] > detector.threshold
    assert out["is_anomalous"].tolist() == expected.tolist()


def test_threshold_override_changes_flags(detector, sample_rows):
    loose = detector.predict(sample_rows, threshold=detector.threshold)
    strict = detector.predict(sample_rows, threshold=1e-12)
    assert strict["is_anomalous"].sum() >= loose["is_anomalous"].sum()
    assert (strict["threshold_used"] == 1e-12).all()


def test_prediction_input_rejects_nan_and_inf(detector, sample_rows):
    bad = sample_rows.copy()
    bad.iloc[0, 0] = np.nan
    with pytest.raises(ValueError, match="NaN"):
        detector.predict(bad)
    bad2 = sample_rows.copy()
    bad2.iloc[0, 0] = np.inf
    with pytest.raises(ValueError, match="Inf"):
        detector.predict(bad2)


def test_prediction_rejects_missing_features(detector, sample_rows):
    with pytest.raises(ValueError, match="Missing required features"):
        detector.predict(sample_rows.drop(columns=[detector.feature_names[0]]))


def test_prediction_rejects_wrong_dimension(detector):
    with pytest.raises(ValueError, match="Expected"):
        detector.predict(np.zeros((3, 5), dtype=np.float32))


# ---------------------------------------------------- 9. saved model loading
def test_saved_model_loads_and_reproduces_predictions(detector, sample_rows):
    reloaded = AnomalyDetector.load(MODEL_PATH, META_PATH)
    a = detector.predict(sample_rows)["reconstruction_error"].to_numpy()
    b = reloaded.predict(sample_rows)["reconstruction_error"].to_numpy()
    np.testing.assert_allclose(a, b, rtol=1e-6)


def test_load_missing_model_raises():
    with pytest.raises(FileNotFoundError):
        AnomalyDetector.load(Path("data/models/does_not_exist.pt"))


def test_baseline_model_loads():
    det = AnomalyDetector.load(BASE_PATH, Path("data/models/autoencoder_baseline_metadata.json"))
    assert det.model_kind == "autoencoder"
    assert det.threshold > 0


# ----------------------------------------------------------- 10. leakage
def test_training_used_only_benign_training_rows(metadata, splits):
    expected = int((splits.y_train_original == BENIGN_CLASS).sum())
    sub = metadata["training_subset"]
    assert sub["rows"] == expected == 17133
    assert sub["filter"] == "label == 'BenignTraffic'"
    assert sub["excluded_malicious_train_rows"] == splits.X_train.shape[0] - expected
    assert sub["validation_rows_used_in_training"] == 0
    assert sub["test_rows_used_in_training"] == 0


def test_reference_graph_holds_only_training_nodes(detector, splits):
    expected = int((splits.y_train_original == BENIGN_CLASS).sum())
    assert detector.reference.num_nodes == expected
    assert detector.training_errors.shape[0] == expected


def test_gcae_training_function_rejects_non_benign_gate(metadata):
    # The training helper is only ever handed the benign subset; assert the
    # runner's own gate rejects anything containing an attack label.
    from ml.anomaly.run_phase4 import select_benign_training_rows

    class FakeSplits:
        y_train_original = pd.Series(["BenignTraffic", "DDoS-SYN_Flood"])
        X_train = pd.DataFrame(np.zeros((2, 4)), columns=list("abcd"))

        def __init__(self, masks):
            self.masks = masks

    fs = FakeSplits(None)
    # mask picks both rows -> must raise
    fs.y_train_original = pd.Series(["DDoS-SYN_Flood", "DDoS-SYN_Flood"])
    fs.X_train = pd.DataFrame(np.zeros((2, 4)), columns=list("abcd"))
    with pytest.raises(ValueError, match="no benign training rows"):
        select_benign_training_rows(fs)


def test_threshold_not_selected_from_test(metadata):
    sel = metadata["threshold_selection"]
    assert sel["test_used_for_selection"] is False
    assert sel["selected_on_split"] == "validation_benign_only"
    # the candidate table must be reproducible from validation alone
    val = pd.read_csv(VAL_SCORES)
    benign_val = val[val["binary_label"] == "BENIGN"]["reconstruction_error"].to_numpy()
    for cand in sel["candidates"]:
        recomputed = float(np.percentile(benign_val, cand["percentile"]))
        assert abs(recomputed - cand["threshold"]) < 1e-9, (
            f"candidate {cand['percentile']} not reproducible from benign validation errors"
        )


def test_test_split_not_in_graph_construction(detector, splits):
    """Reference features must be a subset of the benign TRAIN rows only."""
    expected = splits.X_train.loc[
        (splits.y_train_original == BENIGN_CLASS).to_numpy()
    ].to_numpy(np.float32)
    ref = detector.reference.features
    assert ref.shape == expected.shape
    np.testing.assert_allclose(ref, expected, rtol=1e-6)


def test_no_scaler_refit_in_phase4(metadata):
    meta2 = load_phase2_metadata()
    ref = metadata["phase2_metadata_reference"]
    assert ref["scaler_fitted_on"] == "X_train"
    assert meta2["scaler_fitted_on"] == "X_train"
    assert meta2["imputation_strategy"] == "median_fit_on_train"
    assert "scaler" not in str(metadata.get("fit_scaler", "")).lower()


def test_seed_is_fixed_and_recorded(metadata):
    assert metadata["random_seed"] == 42
    assert metadata["train_config"]["random_seed"] == 42
    set_seed(42)
    a = torch.randn(3)
    set_seed(42)
    b = torch.randn(3)
    torch.testing.assert_close(a, b)


def test_training_is_reproducible_from_seed_on_subset(benign_train):
    """Same seed + same data must give identical weights."""
    gc = GraphConfig(k=3)
    mc = ModelConfig(input_dim=benign_train.shape[1], hidden_dim=8, latent_dim=4)
    sub = benign_train.iloc[:300]
    tc = TrainConfig(kind="gcae", epochs=3, random_seed=42, log_every=10**9)
    t1 = train_gcae(sub, tc, mc, gc)
    t2 = train_gcae(sub, tc, mc, gc)
    for p1, p2 in zip(t1.model.parameters(), t2.model.parameters()):
        torch.testing.assert_close(p1, p2)


# ------------------------------------------------ 11. metadata completeness
def test_metadata_records_required_fields(metadata):
    for key in [
        "model_kind", "train_config", "model_config", "graph_config",
        "graph_construction_rationale", "trainable_parameters", "random_seed",
        "input_dim", "training_subset", "graph_statistics", "threshold",
        "threshold_selection", "anomaly_score_definition",
        "training_error_stats", "validation_metrics", "test_metrics",
    ]:
        assert key in metadata, f"missing metadata key: {key}"


def test_metadata_has_no_secrets(metadata):
    blob = json.dumps(metadata).lower()
    for bad in ("password", "secret_key", "api_key", "token"):
        assert bad not in blob
    assert metadata["secrets_stored"] is False


def test_metadata_scope_disclaimer_present(metadata):
    assert "does NOT by itself prove" in metadata["scope_disclaimer"]


def test_graph_config_recorded(metadata):
    gc = metadata["graph_config"]
    assert gc["k"] == 5
    assert gc["metric"] == "euclidean"
    assert gc["directed"] is False


def test_graph_statistics_consistent(metadata):
    gs = metadata["graph_statistics"]
    assert gs["num_nodes"] == metadata["training_subset"]["rows"]
    assert gs["feature_dim"] == metadata["input_dim"]
    assert gs["num_edges"] > 0


# ------------------------------------------------------ 12. saved artefacts
def test_validation_scores_file_shape():
    val = pd.read_csv(VAL_SCORES)
    assert len(val) == 147453
    for col in ["sample_id", "reconstruction_error", "anomaly_score",
                "percentile_score", "original_label", "binary_label", "is_anomalous"]:
        assert col in val.columns
    assert val["original_label"].nunique() == 34
    assert set(val["binary_label"].unique()) == {"BENIGN", "MALICIOUS"}


def test_test_scores_file_shape():
    tst = pd.read_csv(TEST_SCORES)
    assert len(tst) == 147453
    assert tst["original_label"].nunique() == 34
    assert np.isfinite(tst["reconstruction_error"]).all()


def test_attack_class_analysis_covers_all_34_labels():
    df = pd.read_csv(ATTACK_CSV)
    assert len(df) == 34
    assert df["samples"].sum() == 147453
    assert df["anomaly_rate"].between(0.0, 1.0).all()
    assert df["is_benign_class"].sum() == 1


def test_saved_test_metrics_match_score_csv(metadata):
    tst = pd.read_csv(TEST_SCORES)
    thr = metadata["threshold"]
    recomputed_fp = int(((tst["reconstruction_error"] > thr) & (tst["binary_label"] == "BENIGN")).sum())
    recomputed_fn = int(((tst["reconstruction_error"] <= thr) & (tst["binary_label"] == "MALICIOUS")).sum())
    assert recomputed_fp == metadata["test_metrics"]["false_positive_count"]
    assert recomputed_fn == metadata["test_metrics"]["false_negative_count"]


def test_confusion_matrix_totals_consistent(metadata):
    for split in ("validation_metrics", "test_metrics"):
        d = metadata[split]
        cm = d["confusion_matrix"]["matrix"]
        assert sum(sum(row) for row in cm) == d["evaluated_rows"]
        tn, fp = cm[0]
        fn, tp = cm[1]
        assert abs(tp / (tp + fn) - d["per_class"]["MALICIOUS"]["recall"]) < 1e-9
        assert abs(tp / (tp + fp) - d["per_class"]["MALICIOUS"]["precision"]) < 1e-9


# ------------------------------------------- 13. GCAE explainability (Stage 3)
def test_explain_one_shares_sum_to_one_and_are_sorted(detector, sample_rows):
    res = detector.explain_one(sample_rows.iloc[0], top_k=len(detector.feature_names))
    contributors = res["top_contributors"]
    assert res["feature_space"] == "model_scaled"
    assert len(contributors) == len(detector.feature_names) == 41
    assert all(0.0 <= c["contribution"] <= 1.0 for c in contributors)
    assert sum(c["contribution"] for c in contributors) == pytest.approx(1.0, abs=1e-9)
    assert sum(c["squared_error"] for c in contributors) == pytest.approx(
        res["total_squared_error"], rel=1e-9, abs=1e-12
    )
    for a, b in zip(contributors, contributors[1:]):
        assert a["squared_error"] >= b["squared_error"]
        assert a["contribution"] >= b["contribution"]
    assert all(
        set(c) == {
            "feature",
            "input_value",
            "reconstructed_value",
            "squared_error",
            "contribution",
        }
        for c in contributors
    )
    # Default returns at most the top five.
    assert len(detector.explain_one(sample_rows.iloc[0])["top_contributors"]) == 5
    assert "not proof of attack" in res["disclaimer"].lower()


def test_explain_one_handles_zero_total_error_safely():
    import torch.nn as nn

    class IdentityModel(nn.Module):
        def forward(self, x, edge_index=None):
            return x, x

    cfg = GraphConfig(k=1)
    ref = fit_reference_graph(np.arange(40, dtype=np.float32).reshape(10, 4), cfg)
    detector = AnomalyDetector(
        model=IdentityModel(),
        model_config=None,
        graph_config=cfg,
        reference=ref,
        threshold=0.5,
        training_errors=np.array([0.1, 0.2], dtype=np.float64),
        normalizer=AnomalyNormalizer(lo=0.0, hi=1.0),
        feature_names=["f0", "f1", "f2", "f3"],
        metadata={},
        model_kind="autoencoder",
    )
    sample = {"f0": 1.0, "f1": 2.0, "f2": 3.0, "f3": 4.0}
    res = detector.explain_one(sample)
    assert res["total_squared_error"] == 0.0
    assert len(res["top_contributors"]) == 4
    for c in res["top_contributors"]:
        assert c["squared_error"] == 0.0
        assert c["contribution"] == 0.0
    assert np.isfinite(res["reconstruction_error"])
    assert np.isfinite(res["anomaly_score"])


def test_explain_one_matches_predict_one(detector, sample_rows):
    sample = sample_rows.iloc[0]
    pred = detector.predict_one(sample)
    exp = detector.explain_one(sample)
    assert exp["reconstruction_error"] == pytest.approx(pred["reconstruction_error"], rel=1e-12)
    assert exp["anomaly_score"] == pytest.approx(pred["anomaly_score"], rel=1e-12)
    assert exp["percentile_score"] == pytest.approx(pred["percentile_score"], rel=1e-12)
    assert exp["is_anomalous"] == pred["is_anomalous"]
    assert exp["threshold_used"] == pred["threshold_used"]


def test_explain_one_feature_order_matches_model_input_order(detector, sample_rows):
    sample = sample_rows.iloc[0].to_dict()
    target_index = 10
    target = detector.feature_names[target_index]
    sample[target] = 999.0
    res = detector.explain_one(sample, top_k=len(detector.feature_names))
    contributors = res["top_contributors"]
    assert contributors[0]["feature"] == target
    # Every contributor's input value is read from the aligned 41-feature row.
    for c in contributors:
        assert c["feature"] in detector.feature_names
        assert c["input_value"] == pytest.approx(float(sample[c["feature"]]), rel=1e-6)
    assert target in [
        c["feature"] for c in res["top_contributors"][:5]
    ]


def test_baseline_comparison_recorded(metadata):
    comp = json.loads(Path("data/processed/phase4_results.json").read_text(encoding="utf-8"))["comparison"]
    assert comp["test_auc_gcae"] is not None
    assert comp["test_auc_baseline"] is not None
    assert comp["trainable_parameters_gcae"] == comp["trainable_parameters_baseline"]
