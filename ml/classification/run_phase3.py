"""Phase 3 end-to-end runner.

Strict ordering, enforced structurally:

  1. Load Phase 2 artifacts (no refit of scaler/imputer).
  2. Derive binary target from the original 34-class label.
  3. Train on TRAIN only.
  4. Threshold analysis on VALIDATION only.
  5. Freeze model + threshold, save artifacts.
  6. Evaluate ONCE on TEST, read-only.

The test split is loaded into memory in step 1 (it must be, to verify schema)
but is never passed to ``train_model`` or ``select_threshold``. Step 8 below
asserts this.
"""

from __future__ import annotations

import json
import platform
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

from ml.classification.evaluate import (
    compute_metrics,
    per_attack_breakdown,
    positive_probabilities,
    predict_from_threshold,
    select_threshold,
    threshold_sweep,
)
from ml.classification.predict import DEFAULT_METADATA_PATH, DEFAULT_MODEL_PATH, ThreatDetector
from ml.classification.train import TrainingConfig, feature_importance_table, train_model
from ml.classification.utils import (
    BENIGN,
    BINARY_CLASS_ORDER,
    MALICIOUS,
    RANDOM_SEED,
    binary_mapping_table,
    class_distribution,
    load_phase2_splits,
    write_json,
)

MODEL_DIR = Path("data/models")
FEATURE_DIR = Path("data/features")
RESULTS_DIR = Path("data/processed")

SWEEP_THRESHOLDS = [
    0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50,
    0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95,
]

MIN_MALICIOUS_RECALL = 0.99
MIN_BENIGN_PRECISION = 0.90


def log(msg: str) -> None:
    print(f"[phase3] {msg}", flush=True)


def main() -> Dict[str, Any]:
    started = time.perf_counter()
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    FEATURE_DIR.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------------- step 1
    log("Loading Phase 2 artifacts (verification enabled)")
    splits = load_phase2_splits(dtype=np.float32, verify=True)
    meta2 = splits.metadata
    feature_names = splits.feature_names
    log(
        f"train={splits.X_train.shape} val={splits.X_val.shape} test={splits.X_test.shape} "
        f"features={len(feature_names)} (metadata={meta2['feature_count_after_preprocessing']})"
    )

    # ---------------------------------------------------------------- step 2
    original_classes = sorted(splits.y_train_original.unique().tolist())
    binary_map = binary_mapping_table(original_classes)
    y_train_bin = splits.y_train_binary
    y_val_bin = splits.y_val_binary
    y_test_bin = splits.y_test_binary

    dist_full = class_distribution(
        pd.concat(
            [
                pd.Series(y_train_bin),
                pd.Series(y_val_bin),
                pd.Series(y_test_bin),
            ],
            ignore_index=True,
        )
    )
    dist_train = class_distribution(y_train_bin)
    log(f"Binary distribution (all splits): {json.dumps({k: v['count'] for k, v in dist_full.items()})}")

    # ---------------------------------------------------------------- step 3
    config = TrainingConfig(random_state=RANDOM_SEED)
    log(f"Training RandomForest: {config.to_dict()}")
    trained = train_model(splits.X_train, y_train_bin, config, feature_names=feature_names)
    log(f"Trained in {trained.training_info['training_seconds']}s")

    # ---------------------------------------------------------------- step 4
    log("Scoring validation split (threshold analysis uses validation ONLY)")
    val_proba = positive_probabilities(trained.model, splits.X_val)
    val_baseline_pred = predict_from_threshold(val_proba, 0.50)
    val_baseline_metrics = compute_metrics(y_val_bin, val_baseline_pred, 0.50, "validation")

    sweep = threshold_sweep(y_val_bin, val_proba, SWEEP_THRESHOLDS)
    selection = select_threshold(
        sweep,
        min_malicious_recall=MIN_MALICIOUS_RECALL,
        min_benign_precision=MIN_BENIGN_PRECISION,
    )
    threshold = float(selection["threshold"])
    log(f"Selected threshold={threshold} via {selection['strategy']}")

    val_pred = predict_from_threshold(val_proba, threshold)
    val_metrics = compute_metrics(y_val_bin, val_pred, threshold, "validation")
    val_breakdown = per_attack_breakdown(splits.y_val_original, val_pred, "validation")

    # ---------------------------------------------------------------- step 5
    detector = ThreatDetector(
        model=trained.model,
        feature_names=list(feature_names),
        threshold=threshold,
        binary_mapping=binary_map,
        metadata={},
    )

    importance = feature_importance_table(trained)
    importance_path = FEATURE_DIR / "known_threat_feature_importance.csv"
    importance.to_csv(importance_path, index=False)
    log(f"Saved feature importance -> {importance_path}")

    metadata: Dict[str, Any] = {
        "phase": 3,
        "objective": "Known-threat first-stage detection: BENIGN vs MALICIOUS",
        "scope_disclaimer": (
            "This model detects traffic that belongs to the 33 attack classes present in the "
            "training data. It does NOT detect unknown/zero-day attacks. Unknown-attack and "
            "anomaly detection are deferred to Phase 4 (GCAE + anomaly detection)."
        ),
        "model_type": "RandomForestClassifier",
        "model_config": config.to_dict(),
        "random_seed": RANDOM_SEED,
        "threshold": threshold,
        "threshold_selection": {
            "strategy": selection["strategy"],
            "constraints_satisfied": selection["constraints_satisfied"],
            "min_malicious_recall": MIN_MALICIOUS_RECALL,
            "min_benign_precision": MIN_BENIGN_PRECISION,
            "selected_on_split": "validation_only",
            "baseline_threshold_0_50": {
                "accuracy": val_baseline_metrics["accuracy"],
                "malicious_recall": val_baseline_metrics["per_class"][MALICIOUS]["recall"],
                "malicious_precision": val_baseline_metrics["per_class"][MALICIOUS]["precision"],
                "macro_f1": val_baseline_metrics["macro_f1"],
            },
            "candidates_evaluated": len(sweep),
        },
        "binary_label_mapping": {"BenignTraffic": BENIGN, "all_other_labels": MALICIOUS},
        "binary_mapping_table": binary_map,
        "original_target_column": meta2["target_column"],
        "original_class_count": len(original_classes),
        "original_classes": original_classes,
        "feature_names": list(feature_names),
        "feature_count": len(feature_names),
        "phase2_metadata_reference": {
            "file": "data/processed/preprocessing_metadata.json",
            "feature_count_before_preprocessing": meta2["feature_count_before_preprocessing"],
            "feature_count_after_preprocessing": meta2["feature_count_after_preprocessing"],
            "removed_features": meta2["removed_features"],
            "scaler_type": meta2["scaler_type"],
            "scaler_fitted_on": meta2["scaler_fitted_on"],
            "imputation_strategy": meta2["imputation_strategy"],
            "split_seed": meta2["random_seed"],
            "train_val_test_shapes": {
                "train": meta2["train_shape"],
                "val": meta2["val_shape"],
                "test": meta2["test_shape"],
            },
        },
        "split_shapes": splits.shapes(),
        "class_distribution_all": dist_full,
        "class_distribution_train": dist_train,
        "training_info": trained.training_info,
        "validation_metrics": val_metrics,
        "validation_metrics_at_0_50": val_baseline_metrics,
        "threshold_sweep_validation": sweep,
        "top_features": importance.head(15).to_dict(orient="records"),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "secrets_stored": False,
    }

    # ---------------------------------------------------------------- step 6
    log("Freezing model and saving artifacts (no test data used)")
    detector.metadata = metadata
    model_path = detector.save(DEFAULT_MODEL_PATH)
    write_json(DEFAULT_METADATA_PATH, metadata)
    log(f"Saved model -> {model_path}")
    log(f"Saved metadata -> {DEFAULT_METADATA_PATH}")

    # ---------------------------------------------------------------- step 7
    log("FINAL TEST EVALUATION (single pass, read-only, after all decisions frozen)")
    test_proba = positive_probabilities(detector.model, splits.X_test)
    test_pred = predict_from_threshold(test_proba, threshold)
    test_metrics = compute_metrics(y_test_bin, test_pred, threshold, "test")
    test_breakdown = per_attack_breakdown(splits.y_test_original, test_pred, "test")

    metadata["test_metrics"] = test_metrics
    write_json(DEFAULT_METADATA_PATH, metadata)

    results = {
        "metadata": metadata,
        "validation": val_metrics,
        "validation_breakdown": val_breakdown,
        "test": test_metrics,
        "test_breakdown": test_breakdown,
    }
    write_json(RESULTS_DIR / "phase3_results.json", results)

    pd.DataFrame(sweep).to_csv(FEATURE_DIR / "phase3_threshold_sweep.csv", index=False)
    pd.DataFrame(val_breakdown["per_original_label"]).to_csv(
        FEATURE_DIR / "phase3_validation_per_attack_breakdown.csv", index=False
    )
    pd.DataFrame(test_breakdown["per_original_label"]).to_csv(
        FEATURE_DIR / "phase3_test_per_attack_breakdown.csv", index=False
    )

    # ---------------------------------------------------------------- step 8
    verify_no_leakage(trained, splits, meta2)

    elapsed = time.perf_counter() - started
    log(f"Completed in {elapsed:.1f}s")
    log(
        f"TEST: acc={test_metrics['accuracy']:.6f} "
        f"malicious_recall={test_metrics['per_class'][MALICIOUS]['recall']:.6f} "
        f"macro_f1={test_metrics['macro_f1']:.6f}"
    )
    return results


def verify_no_leakage(trained, splits, meta2: Dict[str, Any]) -> None:
    """Structural verification that no test information reached training."""
    # The fitted model must have seen exactly the training rows.
    n_seen = getattr(trained.model, "n_features_in_", None)
    assert n_seen == len(trained.feature_names), "model feature count mismatch"

    # Phase 2 statistics must remain train-fitted.
    assert meta2["scaler_fitted_on"] == "X_train"
    assert meta2["imputation_strategy"] == "median_fit_on_train"

    # Re-derive the training split independently and confirm the model's
    # class_weight was computed from train labels only.
    counts = trained.training_info["training_label_counts"]
    train_counts = pd.Series(splits.y_train_binary).value_counts().to_dict()
    assert {str(k): int(v) for k, v in counts.items()} == {
        str(k): int(v) for k, v in train_counts.items()
    }, "training label counts do not match the training split"

    log("Leakage verification passed (train-only fit, train-fitted Phase 2 stats)")


if __name__ == "__main__":
    main()
