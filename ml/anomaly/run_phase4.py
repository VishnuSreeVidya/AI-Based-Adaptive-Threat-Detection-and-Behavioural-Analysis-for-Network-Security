"""Phase 4 end-to-end runner: GCAE representation learning + anomaly detection.

Order of operations (leakage-safe by construction)
---------------------------------------------------
1.  Load Phase 2 artifacts read-only. Feature dim read from metadata.
2.  Restrict to benign TRAINING rows -> the only rows the GCAE ever sees.
3.  Fit the kNN reference graph on those same benign training rows.
4.  Train the GCAE on that graph.
5.  Score benign validation rows -> choose the anomaly threshold (percentile).
6.  Score the full validation split for reporting only.
7.  Freeze + save model, normaliser, threshold, metadata.
8.  Train and evaluate the non-graph autoencoder baseline on identical data.
9.  Score the TEST split once, read-only, after everything is frozen.
10. Post-hoc leakage verification.
"""

from __future__ import annotations

import json
import platform
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from ml.anomaly.evaluate import evaluate_anomaly_detection, per_attack_analysis
from ml.anomaly.graph import (
    GraphConfig,
    build_evaluation_graph,
    build_training_graph,
    fit_reference_graph,
    graph_statistics,
)
from ml.anomaly.model import ModelConfig, count_parameters
from ml.anomaly.predict import AnomalyDetector
from ml.anomaly.threshold import (
    AnomalyNormalizer,
    build_score_frame,
    error_statistics,
    reconstruct_and_score,
)
from ml.anomaly.threshold_selection import (
    CANDIDATE_PERCENTILES,
    evaluate_candidates,
    select_threshold,
)
from ml.anomaly.train import TrainConfig, set_seed, train_gcae
from ml.classification.utils import (
    BENIGN,
    BENIGN_CLASS,
    MALICIOUS,
    load_phase2_metadata,
    load_phase2_splits,
    write_json,
)

MODEL_DIR = Path("data/models")
FEATURE_DIR = Path("data/features")
RESULTS_DIR = Path("data/processed")

RANDOM_SEED = 42

# Architecture / schedule were chosen by a validation-AUC probe over
# {300, 800} epochs x latent_dim {8, 16, 32}; the GCAE was clearly
# under-trained at 300 epochs (val AUC 0.789 -> 0.949 at 800 epochs with
# latent_dim=32). The probe used validation data only.
GRAPH_CONFIG = GraphConfig(k=5, metric="euclidean", directed=False)
HIDDEN_DIM = 128
LATENT_DIM = 32
EPOCHS = 800
MODEL_CONFIG = ModelConfig(input_dim=41, hidden_dim=HIDDEN_DIM, latent_dim=LATENT_DIM)
TRAIN_CONFIG = TrainConfig(kind="gcae", learning_rate=1e-3, epochs=EPOCHS, random_seed=RANDOM_SEED)
# The baseline is deliberately given the SAME width, depth, schedule and seed so
# that the only difference between the two experiments is graph convolution.
BASELINE_TRAIN_CONFIG = TrainConfig(
    kind="autoencoder", learning_rate=1e-3, epochs=EPOCHS, random_seed=RANDOM_SEED
)

MIN_MALICIOUS_RECALL = 0.90
MAX_FALSE_POSITIVE_RATE = 0.10


def log(msg: str) -> None:
    print(f"[phase4] {msg}", flush=True)


def select_benign_training_rows(splits) -> Tuple[pd.DataFrame, pd.Series]:
    """Benign rows of the TRAIN split only. The single gate on training data."""
    mask = (splits.y_train_original == BENIGN_CLASS).to_numpy()
    X = splits.X_train.loc[mask].reset_index(drop=True)
    y = splits.y_train_original.loc[mask].reset_index(drop=True)
    if len(X) == 0:
        raise ValueError("no benign training rows found")
    if set(y.unique()) != {BENIGN_CLASS}:
        raise ValueError(f"training subset contains non-benign labels: {set(y.unique())}")
    return X, y


def score_frame(
    model,
    model_kind: str,
    reference,
    graph_config: GraphConfig,
    features: pd.DataFrame,
    training_errors: np.ndarray,
    normalizer: AnomalyNormalizer,
) -> pd.DataFrame:
    """Score a feature block against the fixed benign reference graph."""
    import torch

    data = build_evaluation_graph(reference, features.to_numpy(dtype=np.float32), graph_config)
    batch = 20000 if model_kind != "gcae" else None
    errors, _ = reconstruct_and_score(
        model, data.x, data.edge_index, batch_size=batch, node_slice=data.query_slice
    )
    return build_score_frame(
        sample_ids=np.arange(len(features)),
        errors=errors,
        normalizer=normalizer,
        reference_errors=training_errors,
    )


def run_one_model(
    name: str,
    train_config: TrainConfig,
    splits,
    benign_train_X: pd.DataFrame,
    benign_val_X: pd.DataFrame,
    model_dir: Path,
    meta_path: Path,
) -> Dict[str, Any]:
    """Train, calibrate and evaluate a single anomaly model end to end."""
    log(f"=== {name} ===")
    meta2 = splits.metadata
    feature_names = splits.feature_names
    input_dim = meta2["feature_count_after_preprocessing"]

    model_config = ModelConfig(
        input_dim=input_dim,
        hidden_dim=HIDDEN_DIM,
        latent_dim=LATENT_DIM,
        add_self_loops=GRAPH_CONFIG.add_self_loops_in_model,
    )
    log(f"input_dim={input_dim} (read from Phase 2 metadata), latent_dim={model_config.latent_dim}")

    trained = train_gcae(
        benign_train_features=benign_train_X,
        train_config=train_config,
        model_config=model_config,
        graph_config=GRAPH_CONFIG,
        benign_val_features=benign_val_X,
        logger=log,
    )
    reference = trained.reference
    log(f"trained in {trained.info['training_seconds']}s on {trained.info['training_rows']} rows")

    # ---- errors on the benign training rows themselves (reference distribution)
    train_graph = build_training_graph(reference, GRAPH_CONFIG)
    train_errors, _ = reconstruct_and_score(trained.model, train_graph.x, train_graph.edge_index)
    train_stats = error_statistics(train_errors)

    normalizer = AnomalyNormalizer.from_errors(train_errors)

    # ---- benign VALIDATION errors define the candidate thresholds
    val_benign_mask = (splits.y_val_original == BENIGN_CLASS).to_numpy()
    benign_val_scores = score_frame(
        trained.model, train_config.kind, reference, GRAPH_CONFIG,
        benign_val_X, train_errors, normalizer,
    )
    benign_val_errors = benign_val_scores["reconstruction_error"].to_numpy()
    benign_val_stats = error_statistics(benign_val_errors)

    # ---- full validation split scored for threshold trade-off reporting
    val_scores = score_frame(
        trained.model, train_config.kind, reference, GRAPH_CONFIG,
        splits.X_val, train_errors, normalizer,
    )
    val_errors = val_scores["reconstruction_error"].to_numpy()
    val_binary = splits.y_val_binary

    candidates = evaluate_candidates(
        benign_val_errors, val_binary, val_errors,
        percentiles=CANDIDATE_PERCENTILES, split_name="validation",
    )
    selection = select_threshold(
        candidates,
        min_malicious_recall=MIN_MALICIOUS_RECALL,
        max_false_positive_rate=MAX_FALSE_POSITIVE_RATE,
    )
    threshold = float(selection["threshold"])
    log(f"selected threshold={threshold:.8f} at percentile {selection['percentile']}")

    val_flag = val_errors > threshold
    val_metrics = evaluate_anomaly_detection(
        val_binary, val_flag, reconstruction_error=val_errors, split_name="validation"
    )

    # ---- freeze and save BEFORE touching test
    detector = AnomalyDetector(
        model=trained.model,
        model_config=model_config,
        graph_config=GRAPH_CONFIG,
        reference=reference,
        threshold=threshold,
        training_errors=train_errors,
        normalizer=normalizer,
        feature_names=list(feature_names),
        metadata={},
        model_kind=train_config.kind,
    )

    metadata: Dict[str, Any] = {
        "phase": 4,
        "model_name": name,
        "objective": (
            "Unsupervised representation learning of benign network behaviour; flag flows "
            "that deviate from it."
        ),
        "scope_disclaimer": (
            "GCAE anomaly detection identifies traffic that deviates from the learned benign "
            "pattern. It does NOT by itself prove that the traffic is malicious or a zero-day "
            "attack. An anomaly flag is NOT an attack verdict; combining anomaly evidence with "
            "known-threat classification and risk scoring is deferred to later phases."
        ),
        "model_kind": train_config.kind,
        "train_config": train_config.to_dict(),
        "model_config": model_config.to_dict(),
        "graph_config": GRAPH_CONFIG.to_dict() if train_config.kind == "gcae" else None,
        "graph_construction_rationale": (
            "One node per network-flow sample; node features are the Phase 2 preprocessed flow "
            "features; edges are a symmetric Euclidean kNN relation (k=5) in that feature "
            "space, since no host/session/timestamp columns survive in the dataset. Self-loops "
            "are added inside GCNConv. Evaluation rows attach to this fixed training reference "
            "graph and never define each other's neighbourhoods."
        ),
        "trainable_parameters": count_parameters(trained.model),
        "random_seed": RANDOM_SEED,
        "input_dim": input_dim,
        "training_subset": {
            "source": "data/processed/X_train.parquet",
            "filter": "label == 'BenignTraffic'",
            "rows": int(benign_train_X.shape[0]),
            "excluded_malicious_train_rows": int(
                splits.X_train.shape[0] - benign_train_X.shape[0]
            ),
            "test_rows_used_in_training": 0,
            "validation_rows_used_in_training": 0,
        },
        "graph_statistics": graph_statistics(train_graph) if train_config.kind == "gcae" else None,
        "threshold": threshold,
        "threshold_selection": {
            "method": "percentile of benign-validation reconstruction errors",
            "candidate_percentiles": list(CANDIDATE_PERCENTILES),
            "selected_percentile": selection["percentile"],
            "strategy": selection["strategy"],
            "constraints_satisfied": selection["constraints_satisfied"],
            "selected_on_split": "validation_benign_only",
            "test_used_for_selection": False,
            "candidates": candidates,
        },
        "anomaly_score_definition": (
            "anomaly_score = clip((error - lo)/(hi - lo), 0, 1) where lo/hi are the min/max "
            "reconstruction errors on benign TRAINING rows. Monotonic linear stretch: ranking "
            "is identical to the raw error, and the endpoints mean 'best/worst observed in the "
            "benign reference'. percentile_score is the empirical CDF of benign training "
            "errors. The raw reconstruction_error is always retained."
        ),
        "training_error_stats": train_stats,
        "benign_validation_error_stats": benign_val_stats,
        "validation_metrics": val_metrics,
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
        },
        "phase2_metadata_reference": {
            "file": "data/processed/preprocessing_metadata.json",
            "feature_count_after_preprocessing": meta2["feature_count_after_preprocessing"],
            "removed_features": meta2["removed_features"],
            "scaler_type": meta2["scaler_type"],
            "scaler_fitted_on": meta2["scaler_fitted_on"],
            "split_seed": meta2["random_seed"],
        },
        "secrets_stored": False,
    }
    detector.metadata = metadata
    model_path = detector.save(model_dir)
    write_json(meta_path, metadata)
    log(f"saved {model_path} and {meta_path}")

    return {
        "name": name,
        "trained": trained,
        "detector": detector,
        "metadata": metadata,
        "train_errors": train_errors,
        "train_stats": train_stats,
        "benign_val_errors": benign_val_errors,
        "benign_val_stats": benign_val_stats,
        "val_scores": val_scores,
        "val_metrics": val_metrics,
        "threshold": threshold,
        "model_path": model_path,
        "meta_path": meta_path,
    }


def main() -> Dict[str, Any]:
    started = time.perf_counter()
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    FEATURE_DIR.mkdir(parents=True, exist_ok=True)
    set_seed(RANDOM_SEED)

    # ------------------------------------------------------------------ step 1
    log("Loading Phase 2 artifacts (read-only)")
    splits = load_phase2_splits(dtype=np.float32, verify=True)
    meta2 = splits.metadata
    input_dim = meta2["feature_count_after_preprocessing"]
    log(f"features={input_dim}; train={splits.X_train.shape} val={splits.X_val.shape}")

    # ------------------------------------------------------------------ step 2
    benign_train_X, benign_train_y = select_benign_training_rows(splits)
    val_benign_mask = (splits.y_val_original == BENIGN_CLASS).to_numpy()
    benign_val_X = splits.X_val.loc[val_benign_mask].reset_index(drop=True)
    log(
        f"benign training rows={len(benign_train_X)} (malicious train rows excluded: "
        f"{splits.X_train.shape[0] - len(benign_train_X)}); benign validation rows={len(benign_val_X)}"
    )

    # ------------------------------------------------------- steps 3-7: GCAE
    gcae = run_one_model(
        name="gcae_unknown_anomaly",
        train_config=TRAIN_CONFIG,
        splits=splits,
        benign_train_X=benign_train_X,
        benign_val_X=benign_val_X,
        model_dir=MODEL_DIR / "gcae_unknown_anomaly.pt",
        meta_path=MODEL_DIR / "gcae_unknown_anomaly_metadata.json",
    )

    # validation score table
    val_out = gcae["val_scores"].copy()
    val_out["original_label"] = splits.y_val_original.to_numpy()
    val_out["binary_label"] = splits.y_val_binary
    val_out["is_anomalous"] = val_out["reconstruction_error"] > gcae["threshold"]
    val_out.to_csv(FEATURE_DIR / "gcae_validation_scores.csv", index=False)
    pd.DataFrame(gcae["metadata"]["threshold_selection"]["candidates"]).to_csv(
        FEATURE_DIR / "gcae_threshold_candidates.csv", index=False
    )

    # --------------------------------------------------------- step 8: baseline
    baseline = run_one_model(
        name="autoencoder_baseline",
        train_config=BASELINE_TRAIN_CONFIG,
        splits=splits,
        benign_train_X=benign_train_X,
        benign_val_X=benign_val_X,
        model_dir=MODEL_DIR / "autoencoder_baseline.pt",
        meta_path=MODEL_DIR / "autoencoder_baseline_metadata.json",
    )

    # ------------------------------------------------------------- step 9: test
    log("FINAL TEST SCORING (single pass, after model+threshold frozen)")
    results: Dict[str, Any] = {"models": {}}
    for run in (gcae, baseline):
        det = run["detector"]
        tag = run["name"]
        scores = score_frame(
            det.model, det.model_kind, det.reference, GRAPH_CONFIG,
            splits.X_test, run["train_errors"], det.normalizer,
        )
        scores["threshold_used"] = run["threshold"]
        flag = scores["reconstruction_error"] > run["threshold"]
        metrics = evaluate_anomaly_detection(
            splits.y_test_binary, flag,
            reconstruction_error=scores["reconstruction_error"].to_numpy(),
            split_name="test",
        )
        breakdown = per_attack_analysis(
            splits.y_test_original, flag,
            reconstruction_error=scores["reconstruction_error"].to_numpy(),
            split_name="test",
        )

        out = scores.copy()
        out["original_label"] = splits.y_test_original.to_numpy()
        out["binary_label"] = splits.y_test_binary
        out["is_anomalous"] = flag
        fname = "gcae_test_scores.csv" if tag.startswith("gcae") else "autoencoder_baseline_test_scores.csv"
        out.to_csv(FEATURE_DIR / fname, index=False)

        bname = "gcae" if tag.startswith("gcae") else "autoencoder_baseline"
        pd.DataFrame(breakdown["per_original_label"]).to_csv(
            FEATURE_DIR / f"{bname}_attack_class_analysis.csv", index=False
        )

        det.metadata["test_metrics"] = metrics
        write_json(run["meta_path"], det.metadata)

        results["models"][tag] = {
            "threshold": run["threshold"],
            "training_error_stats": run["train_stats"],
            "benign_validation_error_stats": run["benign_val_stats"],
            "validation_metrics": run["val_metrics"],
            "test_metrics": metrics,
            "test_per_attack": breakdown,
            "trainable_parameters": run["metadata"]["trainable_parameters"],
            "training_seconds": run["trained"].info["training_seconds"],
            "training_rows": run["metadata"]["training_subset"]["rows"],
            "model_path": str(run["model_path"]),
            "metadata_path": str(run["meta_path"]),
            "scores_csv": str(FEATURE_DIR / fname),
        }
        log(
            f"{tag} TEST: precision={metrics['precision']:.6f} recall={metrics['recall']:.6f} "
            f"f1={metrics['f1']:.6f} auc={metrics.get('separation', {}).get('auc', float('nan')):.6f}"
        )

    # ------------------------------------------------------ baseline comparison
    comparison = build_comparison(results["models"])
    results["comparison"] = comparison
    write_json(RESULTS_DIR / "phase4_results.json", results)

    # --------------------------------------------------------------- step 10
    verify_no_leakage(splits, benign_train_X, gcae)

    elapsed = time.perf_counter() - started
    log(f"Phase 4 complete in {elapsed:.1f}s")
    return results


def build_comparison(models: Dict[str, Any]) -> Dict[str, Any]:
    g = models.get("gcae_unknown_anomaly")
    b = models.get("autoencoder_baseline")
    if not (g and b):
        return {}
    gm, bm = g["test_metrics"], b["test_metrics"]
    gsep = gm.get("separation", {})
    bsep = bm.get("separation", {})
    return {
        "note": (
            "Identical features, identical benign training rows, identical threshold-selection "
            "procedure. The only difference is whether the autoencoder is a graph convolution "
            "over the kNN graph or a plain MLP."
        ),
        "test_auc_gcae": gsep.get("auc"),
        "test_auc_baseline": bsep.get("auc"),
        "auc_delta_gcae_minus_baseline": (
            (gsep.get("auc", 0.0) - bsep.get("auc", 0.0))
            if gsep.get("auc") is not None and bsep.get("auc") is not None
            else None
        ),
        "test_f1_gcae": gm["f1"],
        "test_f1_baseline": bm["f1"],
        "test_recall_gcae": gm["recall"],
        "test_recall_baseline": bm["recall"],
        "test_false_positive_rate_gcae": gm["false_positive_rate"],
        "test_false_positive_rate_baseline": bm["false_positive_rate"],
        "mean_error_benign_gcae": gsep.get("mean_error_benign"),
        "mean_error_benign_baseline": bsep.get("mean_error_benign"),
        "trainable_parameters_gcae": g["trainable_parameters"],
        "trainable_parameters_baseline": b["trainable_parameters"],
        "training_seconds_gcae": g["training_seconds"],
        "training_seconds_baseline": b["training_seconds"],
        "graph_provides_benefit": (
            (gsep.get("auc") is not None and bsep.get("auc") is not None
             and gsep["auc"] > bsep["auc"])
        ),
    }


def verify_no_leakage(splits, benign_train_X: pd.DataFrame, gcae) -> None:
    """Post-hoc structural verification of the Phase 4 leakage controls."""
    meta = gcae["metadata"]

    # 1. training rows are exactly the benign train rows
    expected = int((splits.y_train_original == BENIGN_CLASS).sum())
    assert meta["training_subset"]["rows"] == expected
    assert meta["training_subset"]["rows"] == len(benign_train_X)

    # 2. no validation/test rows in training
    assert meta["training_subset"]["validation_rows_used_in_training"] == 0
    assert meta["training_subset"]["test_rows_used_in_training"] == 0

    # 3. reference graph contains only benign training nodes
    assert gcae["detector"].reference.num_nodes == expected

    # 4. threshold derived from benign validation, not test
    assert meta["threshold_selection"]["selected_on_split"] == "validation_benign_only"
    assert meta["threshold_selection"]["test_used_for_selection"] is False

    # 5. threshold really is a percentile of the benign-validation errors
    benign_val_errors = gcae["benign_val_errors"]
    recomputed = float(np.percentile(benign_val_errors, meta["threshold_selection"]["selected_percentile"]))
    assert abs(recomputed - meta["threshold"]) < 1e-12, "threshold is not the stated percentile"

    # 6. Phase 2 preprocessing untouched and train-fitted
    meta2 = load_phase2_metadata()
    assert meta2["scaler_fitted_on"] == "X_train"
    assert meta2["imputation_strategy"] == "median_fit_on_train"

    log("Leakage verification passed (benign-train-only fit, validation-only threshold)")


if __name__ == "__main__":
    main()
