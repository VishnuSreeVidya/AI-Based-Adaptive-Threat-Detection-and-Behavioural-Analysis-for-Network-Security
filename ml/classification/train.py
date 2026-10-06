"""Phase 3 training: benign vs malicious Random Forest baseline.

The model is a *known-threat first-stage detector*. It answers only
"benign or malicious" and never claims to recognise unknown attacks.

Leakage rules enforced by this module:
  * ``fit`` receives the training split only.
  * ``y_test`` is never passed into this module by ``run_phase3.py``.
  * No resampling, no synthetic sampling, no dataset reduction.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from ml.classification.utils import BINARY_CLASS_ORDER, RANDOM_SEED, assert_no_nan_inf


@dataclass
class TrainingConfig:
    """Explicit, reproducible training configuration."""

    n_estimators: int = 120
    max_depth: Optional[int] = 20
    min_samples_leaf: int = 5
    min_samples_split: int = 10
    max_features: str = "sqrt"
    class_weight: str = "balanced"
    random_state: int = RANDOM_SEED
    n_jobs: int = -1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "min_samples_leaf": self.min_samples_leaf,
            "min_samples_split": self.min_samples_split,
            "max_features": self.max_features,
            "class_weight": self.class_weight,
            "random_state": self.random_state,
            "n_jobs": self.n_jobs,
        }


@dataclass
class TrainedModel:
    model: RandomForestClassifier
    config: TrainingConfig
    feature_names: list
    training_info: Dict[str, Any] = field(default_factory=dict)


def build_model(config: TrainingConfig) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=config.n_estimators,
        max_depth=config.max_depth,
        min_samples_leaf=config.min_samples_leaf,
        min_samples_split=config.min_samples_split,
        max_features=config.max_features,
        class_weight=config.class_weight,
        random_state=config.random_state,
        n_jobs=config.n_jobs,
    )


def train_model(
    X_train: pd.DataFrame,
    y_train_binary: np.ndarray,
    config: TrainingConfig,
    feature_names: Optional[list] = None,
) -> TrainedModel:
    """Fit the Random Forest on the training split only.

    ``class_weight='balanced'`` addresses the 2.49% benign / 97.51% malicious
    imbalance via loss weighting, which does not duplicate or synthesise any
    sample and leaves the dataset and split untouched.
    """
    assert_no_nan_inf(X_train, context="X_train")
    y_train_binary = np.asarray(y_train_binary, dtype=object)
    if len(y_train_binary) != X_train.shape[0]:
        raise ValueError("X_train rows and y_train_binary length differ")
    present = set(np.unique(y_train_binary).tolist())
    if not present.issubset(set(BINARY_CLASS_ORDER)):
        raise ValueError(f"unexpected binary labels in training data: {sorted(present)}")

    model = build_model(config)
    start = time.perf_counter()
    model.fit(X_train, y_train_binary)
    elapsed = time.perf_counter() - start

    counts = pd.Series(y_train_binary).value_counts().to_dict()
    info = {
        "training_rows": int(X_train.shape[0]),
        "training_features": int(X_train.shape[1]),
        "training_seconds": round(elapsed, 3),
        "training_label_counts": {str(k): int(v) for k, v in counts.items()},
        "trained_on_split": "train_only",
        "model_classes": [str(c) for c in model.classes_],
        "n_estimators_fitted": len(model.estimators_),
    }
    return TrainedModel(
        model=model,
        config=config,
        feature_names=list(feature_names or X_train.columns),
        training_info=info,
    )


def feature_importance_table(trained: TrainedModel) -> pd.DataFrame:
    """Random Forest impurity-based feature importance.

    Importance reflects how much a feature was used to split the training data
    (association / usefulness). It is NOT evidence of a causal relationship.
    """
    importances = trained.model.feature_importances_
    table = pd.DataFrame(
        {
            "feature": trained.feature_names,
            "importance": [float(v) for v in importances],
        }
    )
    table = table.sort_values("importance", ascending=False).reset_index(drop=True)
    table["rank"] = np.arange(1, len(table) + 1)
    table["cumulative_importance"] = table["importance"].cumsum()
    table = table[["rank", "feature", "importance", "cumulative_importance"]]
    table.attrs["interpretation"] = (
        "Impurity-based importance: association with the training target, not causation."
    )
    return table
