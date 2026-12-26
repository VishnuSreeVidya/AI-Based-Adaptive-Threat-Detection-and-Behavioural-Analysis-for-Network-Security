"""Reusable prediction interface for Phase 4 anomaly detection.

The saved artifact is an :class:`AnomalyDetector` bundle containing the trained
network, the fitted benign reference graph, the error normaliser and the
validation-selected threshold. Nothing is hardcoded: reconstruction errors come
from an actual forward pass, and the score/threshold come from the saved
training statistics.
"""

from __future__ import annotations

import json
import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import numpy as np
import pandas as pd
import torch

from ml.anomaly.graph import GraphConfig, ReferenceGraph, build_evaluation_graph
from ml.anomaly.threshold import (
    AnomalyNormalizer,
    build_score_frame,
    empirical_percentile_scores,
    reconstruct_and_score,
    reconstruct_components,
)

DEFAULT_MODEL_PATH = Path("data/models/gcae_unknown_anomaly.pt")
DEFAULT_METADATA_PATH = Path("data/models/gcae_unknown_anomaly_metadata.json")


@dataclass
class AnomalyDetector:
    """Scores processed feature rows for deviation from learned benign behaviour."""

    model: Any
    model_config: Any
    graph_config: GraphConfig
    reference: ReferenceGraph
    threshold: float
    training_errors: np.ndarray
    normalizer: AnomalyNormalizer
    feature_names: List[str]
    metadata: Dict[str, Any]
    model_kind: str = "gcae"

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
        arr = X.to_numpy(dtype=np.float64)
        if np.isnan(arr).any():
            raise ValueError("NaN detected in prediction input")
        if not np.isfinite(arr).all():
            raise ValueError("Inf/-Inf detected in prediction input")
        return X

    def reconstruction_errors(
        self, X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]]
    ) -> np.ndarray:
        """Raw per-sample MSE reconstruction error from a real forward pass."""
        frame = self._align_features(X)
        data = build_evaluation_graph(self.reference, frame.to_numpy(dtype=np.float32), self.graph_config)
        batch = 20000 if self.model_kind != "gcae" else None
        errors, _ = reconstruct_and_score(
            self.model, data.x, data.edge_index,
            batch_size=batch, node_slice=data.query_slice,
        )
        return errors

    # -------------------------------------------------------------- prediction
    def predict(
        self,
        X: Union[pd.DataFrame, np.ndarray, Dict[str, Any]],
        threshold: Optional[float] = None,
    ) -> pd.DataFrame:
        """Score rows and flag anomalies.

        Returns: sample_id, reconstruction_error, anomaly_score,
        percentile_score, is_anomalous, threshold_used.
        """
        used = float(self.threshold if threshold is None else threshold)
        frame = self._align_features(X)
        errors = self.reconstruction_errors(frame)
        out = build_score_frame(
            sample_ids=np.arange(len(frame)),
            errors=errors,
            normalizer=self.normalizer,
            reference_errors=self.training_errors,
            threshold=used,
        )
        out = out.rename(columns={"anomaly_flag": "is_anomalous"})
        out["threshold_used"] = used
        return out[
            [
                "sample_id",
                "reconstruction_error",
                "anomaly_score",
                "percentile_score",
                "is_anomalous",
                "threshold_used",
            ]
        ]

    def predict_one(
        self,
        sample: Union[Dict[str, Any], pd.Series, np.ndarray],
        threshold: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Single-sample wrapper returning a plain dict."""
        if isinstance(sample, pd.Series):
            sample = sample.to_dict()
        frame = self._align_features(sample)
        row = self.predict(frame, threshold=threshold).iloc[0].to_dict()
        return {
            "sample_id": int(row["sample_id"]),
            "reconstruction_error": float(row["reconstruction_error"]),
            "anomaly_score": float(row["anomaly_score"]),
            "percentile_score": float(row["percentile_score"]),
            "is_anomalous": bool(row["is_anomalous"]),
            "threshold_used": float(row["threshold_used"]),
            "interpretation": (
                "Deviation from learned benign behaviour. Not a confirmation of malicious "
                "or zero-day activity."
            ),
        }

    def explain_one(
        self,
        sample: Union[Dict[str, Any], pd.Series, np.ndarray],
        threshold: Optional[float] = None,
        top_k: int = 5,
    ) -> Dict[str, Any]:
        """Score one sample and attribute its reconstruction error to features.

        Uses ONE forward pass. Per-feature squared error is computed on the
        41 model-scaled input features (StandardScaler units, contract order),
        the same values the GCAE receives. Contribution share is
        ``feature_squared_error / total_squared_error``. If the total error is
        zero (perfect reconstruction), all shares are 0.0.

        A high contribution means the feature contributed more to the
        reconstruction error. It does not prove malicious or zero-day activity.
        """
        if isinstance(sample, pd.Series):
            sample = sample.to_dict()
        used = float(self.threshold if threshold is None else threshold)
        frame = self._align_features(sample)
        x = frame.to_numpy(dtype=np.float32)
        data = build_evaluation_graph(self.reference, x, self.graph_config)
        batch = 20000 if self.model_kind != "gcae" else None
        errors, _, reconstructed = reconstruct_components(
            self.model,
            data.x,
            data.edge_index,
            batch_size=batch,
            node_slice=data.query_slice,
        )
        error = float(errors[0])
        rec_row = np.asarray(reconstructed[0], dtype=np.float64)
        in_row = np.asarray(x[0], dtype=np.float64)
        scores = self.normalizer.normalize(np.array([error], dtype=np.float64))
        pct = float(
            empirical_percentile_scores(
                self.training_errors, np.array([error], dtype=np.float64)
            )[0]
        )

        per_feature = (in_row - rec_row) ** 2
        total = float(np.sum(per_feature))
        if not np.isfinite(total) or total <= 1e-18:
            shares = np.zeros_like(per_feature, dtype=np.float64)
        else:
            shares = per_feature / total

        order = sorted(
            range(len(self.feature_names)),
            key=lambda i: (-float(per_feature[i]), self.feature_names[i]),
        )
        k = max(0, min(int(top_k), len(order)))
        contributors = [
            {
                "feature": self.feature_names[i],
                "input_value": float(in_row[i]),
                "reconstructed_value": float(rec_row[i]),
                "squared_error": float(per_feature[i]),
                "contribution": float(shares[i]),
            }
            for i in order[:k]
        ]
        disclaimer = (
            "Anomaly is not proof of attack; feature contributions explain the "
            "reconstruction error only and do not confirm malicious or zero-day activity."
        )
        return {
            "sample_id": 0,
            "reconstruction_error": error,
            "anomaly_score": float(scores[0]),
            "percentile_score": pct,
            "is_anomalous": bool(error > used),
            "threshold_used": used,
            "feature_space": "model_scaled",
            "total_squared_error": total,
            "top_contributors": contributors,
            "disclaimer": disclaimer,
            "interpretation": (
                "Deviation from learned benign behaviour. Not a confirmation of malicious "
                "or zero-day activity."
            ),
        }

    # ------------------------------------------------------------ persistence
    def save(self, path: Union[str, Path] = DEFAULT_MODEL_PATH) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save(
            {
                "model_state_dict": self.model.state_dict(),
                "model_config": self.model_config,
                "model_kind": self.model_kind,
                "graph_config": self.graph_config,
                "reference": self.reference,
                "threshold": self.threshold,
                "training_errors": np.asarray(self.training_errors),
                "normalizer": self.normalizer,
                "feature_names": list(self.feature_names),
                "metadata": self.metadata,
            },
            path,
        )
        return path

    @classmethod
    def load(
        cls,
        path: Union[str, Path] = DEFAULT_MODEL_PATH,
        metadata_path: Union[str, Path] = DEFAULT_METADATA_PATH,
    ) -> "AnomalyDetector":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"No saved anomaly model at {path}")
        blob = torch.load(path, weights_only=False)

        from ml.anomaly.model import build_model

        model = build_model(blob["model_config"], blob["model_kind"])
        model.load_state_dict(blob["model_state_dict"])
        model.eval()

        meta_path = Path(metadata_path)
        metadata = blob.get("metadata", {})
        if meta_path.exists():
            metadata = json.loads(meta_path.read_text(encoding="utf-8"))

        return cls(
            model=model,
            model_config=blob["model_config"],
            graph_config=blob["graph_config"],
            reference=blob["reference"],
            threshold=float(blob["threshold"]),
            training_errors=np.asarray(blob["training_errors"]),
            normalizer=blob["normalizer"],
            feature_names=list(blob["feature_names"]),
            metadata=metadata,
            model_kind=blob.get("model_kind", "gcae"),
        )


def load_detector(
    model_path: Union[str, Path] = DEFAULT_MODEL_PATH,
    metadata_path: Union[str, Path] = DEFAULT_METADATA_PATH,
) -> AnomalyDetector:
    return AnomalyDetector.load(model_path, metadata_path)
