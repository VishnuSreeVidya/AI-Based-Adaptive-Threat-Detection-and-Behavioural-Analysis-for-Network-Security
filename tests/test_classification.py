"""Tests for the Phase 3 known-threat binary classifier.

These tests exercise the real saved artifacts where possible and include a
genuine leakage verification (not a tautology).
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ml.classification.utils import (
    BENIGN,
    BENIGN_CLASS,
    BINARY_CLASS_ORDER,
    MALICIOUS,
    binary_mapping_table,
    class_distribution,
    derive_binary_labels,
    load_phase2_metadata,
    load_phase2_splits,
)

MODEL_PATH = Path("data/models/known_threat_binary_rf.pkl")
METADATA_PATH = Path("data/models/known_threat_binary_rf_metadata.json")
IMPORTANCE_PATH = Path("data/features/known_threat_feature_importance.csv")

pytestmark = pytest.mark.skipif(
    not MODEL_PATH.exists(), reason="Phase 3 artifacts not built; run ml.classification.run_phase3"
)


# --------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def metadata():
    return json.loads(METADATA_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def detector():
    from ml.classification.predict import ThreatDetector

    return ThreatDetector.load(MODEL_PATH, METADATA_PATH)


@pytest.fixture(scope="module")
def sample_rows():
    splits = load_phase2_splits(dtype=np.float32, verify=False)
    return splits.X_train.iloc[:64].copy()


# ------------------------------------------------------- 1. binary label logic
def test_binary_label_generation_is_correct():
    labels = [BENIGN_CLASS, "DDoS-ICMP_Flood", "Uploading_Attack", "Mirai-greeth_flood"]
    out = derive_binary_labels(labels)
    assert out[0] == BENIGN
    assert list(out[1:]) == [MALICIOUS, MALICIOUS, MALICIOUS]


def test_every_known_attack_class_maps_to_malicious():
    meta2 = load_phase2_metadata()
    classes = list(meta2["class_mapping"].keys())
    out = derive_binary_labels(classes)
    benign_positions = [i for i, c in enumerate(classes) if c == BENIGN_CLASS]
    for i, label in enumerate(out):
        if i in benign_positions:
            assert label == BENIGN
        else:
            assert label == MALICIOUS
    assert len(benign_positions) == 1


def test_binary_mapping_is_total_and_explicit():
    classes = ["BenignTraffic", "DDoS-SYN_Flood", "XSS"]
    table = binary_mapping_table(classes)
    assert table == {
        "BenignTraffic": BENIGN,
        "DDoS-SYN_Flood": MALICIOUS,
        "XSS": MALICIOUS,
    }


def test_class_distribution_percentages_sum_to_100():
    dist = class_distribution(derive_binary_labels(["BenignTraffic"] * 25 + ["XSS"] * 75))
    assert dist[BENIGN]["count"] == 25
    assert dist[MALICIOUS]["count"] == 75
    assert dist["total"]["count"] == 100
    assert dist[BENIGN]["percent"] == 25.0
    assert dist[MALICIOUS]["percent"] == 75.0


# --------------------------------------------- 2. original labels recoverable
def test_original_34_class_labels_remain_recoverable(metadata):
    assert metadata["original_target_column"] == "label"
    assert metadata["original_class_count"] == 34
    assert len(metadata["original_classes"]) == 34
    assert BENIGN_CLASS in metadata["original_classes"]
    assert len(metadata["binary_mapping_table"]) == 34


def test_original_labels_align_with_features_in_splits():
    splits = load_phase2_splits(dtype=np.float32, verify=False)
    total_rows = sum(len(s) for s in (splits.y_train_original, splits.y_val_original, splits.y_test_original))
    assert total_rows == splits.metadata["after_drop_duplicates_shape"][0]
    # every original label still resolves to a binary class
    table = binary_mapping_table(sorted(set(splits.y_train_original.unique())))
    assert set(table.values()) == {BENIGN, MALICIOUS}


def test_per_attack_breakdown_covers_all_34_labels():
    path = Path("data/features/phase3_test_per_attack_breakdown.csv")
    assert path.exists()
    df = pd.read_csv(path)
    assert len(df) == 34
    assert df["samples"].sum() > 0


# ------------------------------------------------------- 3. model can be trained
def test_model_is_a_random_forest_with_expected_config(detector, metadata):
    from sklearn.ensemble import RandomForestClassifier

    assert isinstance(detector.model, RandomForestClassifier)
    cfg = metadata["model_config"]
    assert detector.model.n_estimators == cfg["n_estimators"]
    assert detector.model.random_state == 42
    assert cfg["class_weight"] == "balanced"


def test_training_used_only_training_rows(detector, metadata):
    assert metadata["training_info"]["trained_on_split"] == "train_only"
    assert metadata["training_info"]["training_rows"] == metadata["split_shapes"]["train"]["rows"]
    assert metadata["training_info"]["training_rows"] < metadata["split_shapes"]["val"]["rows"] * 5


def test_feature_count_matches_phase2_metadata(detector, metadata):
    meta2 = load_phase2_metadata()
    assert len(detector.feature_names) == meta2["feature_count_after_preprocessing"]
    assert detector.feature_names == meta2["feature_names"]
    assert detector.model.n_features_in_ == len(detector.feature_names)


# ------------------------------------------------- 4/5/6/7. prediction contract
def test_prediction_output_shape_and_columns(detector, sample_rows):
    out = detector.predict(sample_rows)
    expected = [
        "predicted_binary_label",
        "malicious_probability",
        "benign_probability",
        "confidence",
        "threshold_used",
    ]
    assert list(out.columns) == expected
    assert len(out) == len(sample_rows)


def test_prediction_single_row_shape(detector, sample_rows):
    result = detector.predict_one(sample_rows.iloc[0])
    assert set(result) == {
        "predicted_binary_label",
        "malicious_probability",
        "benign_probability",
        "confidence",
        "threshold_used",
    }


def test_predicted_labels_are_only_benign_or_malicious(detector, sample_rows):
    out = detector.predict(sample_rows)
    assert set(out["predicted_binary_label"].unique()).issubset({BENIGN, MALICIOUS})


def test_probabilities_within_unit_interval(detector, sample_rows):
    out = detector.predict(sample_rows)
    for col in ("malicious_probability", "benign_probability", "confidence"):
        assert out[col].between(0.0, 1.0).all(), f"{col} outside [0, 1]"


def test_probabilities_sum_to_one(detector, sample_rows):
    out = detector.predict(sample_rows)
    total = out["malicious_probability"] + out["benign_probability"]
    np.testing.assert_allclose(total.to_numpy(), 1.0, atol=1e-9)


def test_probabilities_come_from_model_not_hardcoded(detector, sample_rows):
    out = detector.predict(sample_rows)
    proba = detector.model.predict_proba(detector._align_features(sample_rows))
    classes = list(detector.model.classes_)
    np.testing.assert_allclose(
        out["malicious_probability"].to_numpy(), proba[:, classes.index(MALICIOUS)], atol=1e-12
    )


# -------------------------------------------------------- 8/9. model round-trip
def test_saved_model_loads(detector):
    assert detector.model is not None
    assert hasattr(detector.model, "predict_proba")
    assert len(detector.model.estimators_) > 0


def test_loaded_model_produces_valid_predictions(detector, sample_rows):
    out = detector.predict(sample_rows)
    assert out["predicted_binary_label"].notna().all()
    assert out["confidence"].between(0.5, 1.0).all()
    # reloading from disk reproduces identical output
    from ml.classification.predict import ThreatDetector

    reloaded = ThreatDetector.load(MODEL_PATH, METADATA_PATH)
    np.testing.assert_allclose(
        reloaded.predict(sample_rows)["malicious_probability"].to_numpy(),
        out["malicious_probability"].to_numpy(),
        atol=1e-12,
    )


# ------------------------------------------------------- 10. threshold handling
def test_threshold_recorded_and_applied(detector, metadata, sample_rows):
    assert 0.0 < detector.threshold <= 1.0
    assert detector.threshold == metadata["threshold"]
    out = detector.predict(sample_rows)
    assert (out["threshold_used"] == detector.threshold).all()
    manual = np.where(
        out["malicious_probability"].to_numpy() >= detector.threshold, MALICIOUS, BENIGN
    )
    assert list(out["predicted_binary_label"]) == list(manual)


def test_threshold_override_changes_decisions(detector, sample_rows):
    strict = detector.predict(sample_rows, threshold=0.99)
    assert (strict["threshold_used"] == 0.99).all()
    # a near-1.0 threshold must not flag more traffic than the selected threshold
    base = detector.predict(sample_rows)
    assert (
        (strict["predicted_binary_label"] == MALICIOUS).sum()
        <= (base["predicted_binary_label"] == MALICIOUS).sum()
    )


def test_invalid_threshold_rejected(detector, sample_rows):
    for bad in (-0.1, 1.5):
        with pytest.raises(ValueError):
            detector.predict(sample_rows, threshold=bad)


def test_threshold_selected_on_validation_only(metadata):
    sel = metadata["threshold_selection"]
    assert sel["selected_on_split"] == "validation_only"
    assert sel["candidates_evaluated"] > 0
    assert metadata["threshold"] in [r["threshold"] for r in metadata["threshold_sweep_validation"]]


# ------------------------------------------- 11. NaN/Inf in prediction I/O
def test_prediction_input_rejects_nan_and_inf(detector, sample_rows):
    nan_row = sample_rows.copy()
    nan_row.iloc[0, 0] = np.nan
    with pytest.raises(ValueError, match="NaN"):
        detector.predict(nan_row)

    inf_row = sample_rows.copy()
    inf_row.iloc[0, 0] = np.inf
    with pytest.raises(ValueError, match="Inf"):
        detector.predict(inf_row)


def test_prediction_output_has_no_nan_or_inf(detector, sample_rows):
    out = detector.predict(sample_rows)
    assert out.notna().all().all()
    numeric = out[["malicious_probability", "benign_probability", "confidence", "threshold_used"]]
    assert np.isfinite(numeric.to_numpy()).all()


def test_missing_feature_column_is_rejected(detector, sample_rows):
    with pytest.raises(ValueError, match="Missing required features"):
        detector.predict(sample_rows.drop(columns=[detector.feature_names[0]]))


# --------------------------------------------------------- 15. leakage checks
def test_scaler_and_imputer_remain_train_fitted(metadata):
    meta2 = load_phase2_metadata()
    assert meta2["scaler_fitted_on"] == "X_train"
    assert meta2["imputation_strategy"] == "median_fit_on_train"
    assert metadata["phase2_metadata_reference"]["scaler_fitted_on"] == "X_train"


def test_no_full_dataset_statistics_used_by_classifier(metadata):
    """The model must not have been fitted on train+val+test rows."""
    splits = load_phase2_splits(dtype=np.float32, verify=False)
    train_rows = splits.X_train.shape[0]
    all_rows = splits.X_train.shape[0] + splits.X_val.shape[0] + splits.X_test.shape[0]
    fitted_rows = metadata["training_info"]["training_rows"]

    assert fitted_rows == train_rows
    assert fitted_rows < all_rows, "classifier appears fitted on more than the training split"
    # fitting on train+val+test would need strictly more rows than the train split holds
    train_plus_val = train_rows + metadata["split_shapes"]["val"]["rows"]
    assert fitted_rows < train_plus_val < all_rows
    # The class_weight='balanced' weights must be derivable from train labels only.
    train_counts = pd.Series(splits.y_train_binary).value_counts().to_dict()
    assert metadata["training_info"]["training_label_counts"] == {
        str(k): int(v) for k, v in train_counts.items()
    }


def test_test_labels_not_inferred_from_training_counts(metadata):
    """Training label counts must equal train-split counts, not full-data counts."""
    splits = load_phase2_splits(dtype=np.float32, verify=False)
    train_counts = pd.Series(splits.y_train_binary).value_counts().to_dict()
    full_counts = pd.Series(
        pd.concat(
            [
                pd.Series(splits.y_train_binary),
                pd.Series(splits.y_val_binary),
                pd.Series(splits.y_test_binary),
            ],
            ignore_index=True,
        )
    ).value_counts().to_dict()

    recorded = metadata["training_info"]["training_label_counts"]
    assert recorded[BENIGN] == train_counts[BENIGN]
    assert recorded[BENIGN] != full_counts[BENIGN], "training counts match full data (suspicious)"


def test_test_evaluation_is_single_and_read_only(metadata):
    assert "test_metrics" in metadata
    test_metrics = metadata["test_metrics"]
    assert test_metrics["evaluated_rows"] == metadata["split_shapes"]["test"]["rows"]
    # reported metrics must be internally consistent with the confusion matrix
    cm = test_metrics["confusion_matrix"]["matrix"]
    total = sum(sum(row) for row in cm)
    assert total == test_metrics["evaluated_rows"]
    # confusion_matrix rows = [BENIGN, MALICIOUS], cols = [BENIGN, MALICIOUS]
    tn, fp = cm[0]
    fn, tp = cm[1]
    assert fp + tn == test_metrics["actual_negative_count"]
    assert fn + tp == test_metrics["actual_positive_count"]
    recomputed_recall = tp / (tp + fn)
    assert abs(recomputed_recall - test_metrics["per_class"][MALICIOUS]["recall"]) < 1e-9
    recomputed_precision = tp / (tp + fp)
    assert abs(recomputed_precision - test_metrics["per_class"][MALICIOUS]["precision"]) < 1e-9


def test_test_metrics_are_not_used_for_threshold(metadata):
    """Threshold must be justified by validation numbers only."""
    sel = metadata["threshold_selection"]
    assert sel["selected_on_split"] == "validation_only"
    baseline = sel["baseline_threshold_0_50"]
    # the 0.50 baseline recorded in metadata must be the VALIDATION figure
    val_at_half = metadata["validation_metrics_at_0_50"]
    assert baseline["accuracy"] == val_at_half["accuracy"]
    assert baseline["malicious_recall"] == val_at_half["per_class"][MALICIOUS]["recall"]
    assert baseline["macro_f1"] == val_at_half["macro_f1"]
    # the chosen threshold must appear in the validation sweep
    chosen = [r for r in metadata["threshold_sweep_validation"] if r["threshold"] == metadata["threshold"]]
    assert len(chosen) == 1
    # and lowering the threshold below 0.50 must not increase false negatives on validation
    higher = [r for r in metadata["threshold_sweep_validation"] if r["threshold"] > metadata["threshold"]]
    assert all(r["false_negatives"] >= chosen[0]["false_negatives"] for r in higher)


# ------------------------------------------------------------- 12. importances
def test_feature_importance_saved_for_all_features(metadata):
    assert IMPORTANCE_PATH.exists()
    df = pd.read_csv(IMPORTANCE_PATH)
    assert len(df) == metadata["feature_count"]
    assert set(df["feature"]) == set(metadata["feature_names"])
    assert abs(df["importance"].sum() - 1.0) < 1e-6
    assert (df["importance"] >= 0).all()
    assert df["rank"].is_unique


def test_feature_importance_sorted_descending():
    df = pd.read_csv(IMPORTANCE_PATH)
    assert df["importance"].is_monotonic_decreasing


# -------------------------------------------------------- 13. metadata sanity
def test_metadata_records_required_fields(metadata):
    required = [
        "model_type",
        "model_config",
        "random_seed",
        "threshold",
        "binary_label_mapping",
        "binary_mapping_table",
        "original_target_column",
        "original_classes",
        "feature_names",
        "feature_count",
        "phase2_metadata_reference",
        "split_shapes",
        "validation_metrics",
        "test_metrics",
    ]
    for key in required:
        assert key in metadata, f"missing metadata key: {key}"


def test_metadata_records_no_secrets(metadata):
    blob = json.dumps(metadata).lower()
    for forbidden in ("password", "secret_key", "api_key", "token"):
        assert forbidden not in blob, f"possible secret in metadata: {forbidden}"
    assert metadata["secrets_stored"] is False


def test_detector_resolves_original_label(detector):
    assert detector.resolve_original_label("BenignTraffic") == BENIGN
    assert detector.resolve_original_label("DDoS-ICMP_Flood") == MALICIOUS
    assert detector.is_known_attack("Uploading_Attack") is True
    assert detector.is_known_attack("BenignTraffic") is False


def test_scope_disclaimer_present(metadata):
    assert "does NOT detect unknown" in metadata["scope_disclaimer"]
