"""Reusable prediction interface for the Phase 3 known-threat detector.

The saved artifact is a :class:`ThreatDetector` bundle holding the fitted
Random Forest, the Phase 2 feature order, the binary-label mapping and the
validation-selected decision threshold. Every probability returned by
:meth:`ThreatDetector.predict` comes from ``predict_proba`` on the trained
model - nothing is hardcoded.
"""

from __future__ import annotations

import json
import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import numpy as np
import pandas as pd

from ml.classification.evaluate import positive_probabilities, predict_from_threshold
from ml.classification.utils import BENIGN, BINARY_CLASS_ORDER, MALICIOUS, assert_no_nan_inf

DEFAULT_MODEL_PATH = Path("data/models/known_threat_binary_rf.pkl")
DEFAULT_METADATA_PATH = Path("data/models/known_threat_binary_rf_metadata.json")


@dataclass
class ThreatDetector:
    """Benign vs malicious predictor with a configurable decision threshold."""

    model: Any
    feature_names: List[str]
    threshold: float
    binary_mapping: Dict[str, str]
    metadata: Dict[str, Any]

    # ------------------------------------------------------------------ utils
    def _align_features(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]) -> pd.DataFrame:
        if isinstance(X, dict):
            X = pd.DataFrame([X])
        if isinstance(X, np.ndarray):
            if X.ndim == 1:
                X = X.reshape(1, -1)
            if X.shape[1] != len(self.feature_names):
                raise ValueError(
                    f"Expected {len(self.feature_names)} features, received {X.shape[1]}"
                )
            X = pd.DataFrame(X, columns=self.feature_names)
        if not isinstance(X, pd.DataFrame):
            raise TypeError(f"Unsupported input type: {type(X).__name__}")

        missing = [c for c in self.feature_names if c not in X.columns]
        if missing:
            raise ValueError(f"Missing required features: {missing}")
        X = X[self.feature_names]
        assert_no_nan_inf(X, context="prediction input")
        return X

    def probabilities(self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]) -> pd.DataFrame:
        """P(BENIGN) and P(MALICIOUS) per row, straight from the model."""
        frame = self._align_features(X)
        proba = self.model.predict_proba(frame)
        classes = list(self.model.classes_)
        out = {}
        for cls in BINARY_CLASS_ORDER:
            out[f"{cls.lower()}_probability"] = (
                proba[:, classes.index(cls)].astype(float) if cls in classes else np.zeros(len(frame))
            )
        return pd.DataFrame(out, index=frame.index)

    # -------------------------------------------------------------- prediction
    def predict(
        self,
        X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]],
        threshold: Optional[float] = None,
        include_probabilities: bool = True,
    ) -> pd.DataFrame:
        """Predict binary labels for one or many samples.

        Returns columns: predicted_binary_label, malicious_probability,
        benign_probability, confidence, threshold_used.
        """
        used_threshold = float(self.threshold if threshold is None else threshold)
        if not 0.0 <= used_threshold <= 1.0:
            raise ValueError(f"threshold must be in [0, 1], got {used_threshold}")

        probs = self.probabilities(X)
        malicious = probs["malicious_probability"].to_numpy()
        benign = probs["benign_probability"].to_numpy()
        labels = predict_from_threshold(malicious, used_threshold)
        confidence = np.maximum(malicious, benign)

        result = pd.DataFrame(
            {
                "predicted_binary_label": labels,
                "malicious_probability": malicious,
                "benign_probability": benign,
                "confidence": confidence,
                "threshold_used": np.full(len(probs), used_threshold),
            },
            index=probs.index,
        )
        if not include_probabilities:
            result = result.drop(columns=["malicious_probability", "benign_probability"])
        return result

    def predict_one(
        self,
        sample: Union[Dict[str, Any], pd.Series, np.ndarray],
        threshold: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Single-sample convenience wrapper returning a plain dict."""
        if isinstance(sample, pd.Series):
            sample = sample.to_dict()
        frame = self._align_features(sample)
        record = self.predict(frame, threshold=threshold).iloc[0].to_dict()
        return {
            "predicted_binary_label": record["predicted_binary_label"],
            "malicious_probability": float(record["malicious_probability"]),
            "benign_probability": float(record["benign_probability"]),
            "confidence": float(record["confidence"]),
            "threshold_used": float(record["threshold_used"]),
        }

    def resolve_original_label(self, original_label: str) -> str:
        """Map an original 34-class label to its binary class."""
        return self.binary_mapping[str(original_label)]

    def is_known_attack(self, original_label: str) -> bool:
        return self.resolve_original_label(original_label) == MALICIOUS

    # ------------------------------------------------------------ persistence
    def save(self, path: Union[str, Path] = DEFAULT_MODEL_PATH) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "wb") as fh:
            pickle.dump(self, fh)
        return path

    @classmethod
    def load(
        cls,
        path: Union[str, Path] = DEFAULT_MODEL_PATH,
        metadata_path: Union[str, Path] = DEFAULT_METADATA_PATH,
    ) -> "ThreatDetector":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"No saved model at {path}")
        with open(path, "rb") as fh:
            detector = pickle.load(fh)
        if not isinstance(detector, cls):
            raise TypeError(f"{path} does not contain a ThreatDetector")
        meta_path = Path(metadata_path)
        if meta_path.exists():
            detector.metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        return detector


def load_detector(
    model_path: Union[str, Path] = DEFAULT_MODEL_PATH,
    metadata_path: Union[str, Path] = DEFAULT_METADATA_PATH,
) -> ThreatDetector:
    return ThreatDetector.load(model_path, metadata_path)


def predict_dataframe(
    X: pd.DataFrame,
    detector: Optional[ThreatDetector] = None,
    threshold: Optional[float] = None,
) -> pd.DataFrame:
    """Functional wrapper: predict on an already-preprocessed dataframe."""
    det = detector or load_detector()
    return det.predict(X, threshold=threshold)
