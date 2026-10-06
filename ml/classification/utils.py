"""Shared utilities for Phase 3 known-threat binary classification.

This module never re-implements Phase 2 preprocessing. It only *loads* the
artifacts produced by ``ml.preprocessing.preprocess`` and derives the binary
target from the original 34-class ``label``.

Design constraints enforced here:
  * The original ``label`` column is always preserved alongside the derived
    binary label so that MALICIOUS predictions can later be resolved back to
    the specific attack type.
  * Phase 2 scaler/imputer statistics stay train-fitted; this module never
    refits them.
  * No test-split labels are ever exposed to training/threshold code paths.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import numpy as np
import pandas as pd

RANDOM_SEED = 42

BENIGN_CLASS = "BenignTraffic"
BENIGN = "BENIGN"
MALICIOUS = "MALICIOUS"
BINARY_CLASSES: Tuple[str, str] = (BENIGN, MALICIOUS)

#: Canonical class ordering used everywhere for indices/columns.
BINARY_CLASS_ORDER: Tuple[str, str] = (BENIGN, MALICIOUS)


def derive_binary_labels(labels: Iterable[Any]) -> np.ndarray:
    """Map original 34-class labels onto {BENIGN, MALICIOUS}.

    BenignTraffic -> BENIGN
    every other label -> MALICIOUS

    The mapping is total and deterministic: it never drops, merges or renames
    an original attack class.
    """
    labels_array = np.asarray(list(labels), dtype=object)
    if labels_array.size == 0:
        return np.empty(0, dtype=object)
    return np.where(labels_array == BENIGN_CLASS, BENIGN, MALICIOUS).astype(object)


def binary_mapping_table(original_classes: Iterable[str]) -> Dict[str, str]:
    """Return the explicit original-label -> binary-label mapping."""
    return {str(c): (BENIGN if str(c) == BENIGN_CLASS else MALICIOUS) for c in original_classes}


def class_distribution(binary_labels: Iterable[Any]) -> Dict[str, Dict[str, float]]:
    """Counts and percentages for BENIGN / MALICIOUS."""
    series = pd.Series(list(binary_labels), dtype=object)
    total = int(series.size)
    out: Dict[str, Dict[str, float]] = {}
    for cls in BINARY_CLASS_ORDER:
        count = int((series == cls).sum())
        out[cls] = {
            "count": count,
            "percent": (count / total * 100.0) if total else 0.0,
        }
    out["total"] = {"count": total, "percent": 100.0 if total else 0.0}
    return out


@dataclass
class Phase2Splits:
    """Train/val/test feature matrices plus original labels."""

    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train_original: pd.Series
    y_val_original: pd.Series
    y_test_original: pd.Series
    feature_names: List[str]
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def y_train_binary(self) -> np.ndarray:
        return derive_binary_labels(self.y_train_original)

    @property
    def y_val_binary(self) -> np.ndarray:
        return derive_binary_labels(self.y_val_original)

    @property
    def y_test_binary(self) -> np.ndarray:
        return derive_binary_labels(self.y_test_original)

    def shapes(self) -> Dict[str, Dict[str, int]]:
        return {
            "train": {"rows": int(self.X_train.shape[0]), "features": int(self.X_train.shape[1])},
            "val": {"rows": int(self.X_val.shape[0]), "features": int(self.X_val.shape[1])},
            "test": {"rows": int(self.X_test.shape[0]), "features": int(self.X_test.shape[1])},
        }


def load_phase2_metadata(processed_dir: str | Path = "data/processed") -> Dict[str, Any]:
    path = Path(processed_dir) / "preprocessing_metadata.json"
    if not path.exists():
        raise FileNotFoundError(
            f"Phase 2 metadata not found at {path}. Run `python -m ml.preprocessing.run_pipeline` first."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def load_phase2_splits(
    processed_dir: str | Path = "data/processed",
    dtype: Any = np.float32,
    verify: bool = True,
) -> Phase2Splits:
    """Load Phase 2 parquet splits and verify their integrity.

    Feature schema, row/label alignment, NaN/Inf absence and the feature count
    recorded in Phase 2 metadata are all checked when ``verify=True``.
    """
    processed_dir = Path(processed_dir)
    metadata = load_phase2_metadata(processed_dir)

    def _x(name: str) -> pd.DataFrame:
        return pd.read_parquet(processed_dir / name).astype(dtype)

    def _y(name: str) -> pd.Series:
        return pd.read_parquet(processed_dir / name)["label"].astype(str)

    X_train, X_val, X_test = _x("X_train.parquet"), _x("X_val.parquet"), _x("X_test.parquet")
    y_train, y_val, y_test = _y("y_train.parquet"), _y("y_val.parquet"), _y("y_test.parquet")

    if verify:
        expected_features = metadata["feature_names"]
        for split_name, X in (("train", X_train), ("val", X_val), ("test", X_test)):
            if list(X.columns) != list(expected_features):
                raise ValueError(
                    f"{split_name} feature schema does not match Phase 2 metadata."
                )
            if X.isna().any().any():
                raise ValueError(f"{split_name} features contain NaN.")
            arr = X.to_numpy()
            if not np.isfinite(arr).all():
                raise ValueError(f"{split_name} features contain Inf/-Inf.")
            if X.shape[1] != metadata["feature_count_after_preprocessing"]:
                raise ValueError(
                    f"{split_name} feature count {X.shape[1]} != metadata "
                    f"{metadata['feature_count_after_preprocessing']}"
                )

        for split_name, X, y, meta_key in (
            ("train", X_train, y_train, "train_shape"),
            ("val", X_val, y_val, "val_shape"),
            ("test", X_test, y_test, "test_shape"),
        ):
            if X.shape[0] != y.shape[0]:
                raise ValueError(f"{split_name} rows ({X.shape[0]}) != labels ({y.shape[0]})")
            expected_rows = metadata[meta_key][0]
            if X.shape[0] != expected_rows:
                raise ValueError(f"{split_name} rows {X.shape[0]} != metadata {expected_rows}")

        removed = set(metadata.get("removed_features", []))
        leaked = removed.intersection(X_train.columns)
        if leaked:
            raise ValueError(f"Phase 2 removed features reappeared in data: {sorted(leaked)}")

        n_classes = y_train.nunique()
        if n_classes != len(metadata["class_mapping"]):
            raise ValueError(f"train labels expose {n_classes} classes, metadata says {len(metadata['class_mapping'])}")

    return Phase2Splits(
        X_train=X_train,
        X_val=X_val,
        X_test=X_test,
        y_train_original=y_train,
        y_val_original=y_val,
        y_test_original=y_test,
        feature_names=list(X_train.columns),
        metadata=metadata,
    )


def assert_no_nan_inf(X: pd.DataFrame | np.ndarray, context: str = "features") -> None:
    """Raise if NaN or Inf/-Inf is present."""
    if isinstance(X, pd.DataFrame):
        if X.isna().any().any():
            raise ValueError(f"NaN detected in {context}")
        arr = X.to_numpy()
    else:
        arr = np.asarray(X)
        if np.isnan(arr).any():
            raise ValueError(f"NaN detected in {context}")
    if not np.isfinite(arr).all():
        raise ValueError(f"Inf/-Inf detected in {context}")


def write_json(path: str | Path, payload: Dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=_json_default), encoding="utf-8")


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, (np.bool_,)):
        return bool(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")
