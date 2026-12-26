from __future__ import annotations

import math
import threading
from typing import Any, Dict, List, Tuple

from ml.anomaly.predict import load_detector as load_anomaly_detector
from ml.classification.predict import load_detector as load_classification_detector
from ml.risk.fuzzy_engine import RiskEngine

_lock = threading.Lock()
_cache: Dict[str, Any] = {}


def _components() -> Tuple[Any, Any, RiskEngine]:
    with _lock:
        if "classification" not in _cache:
            _cache["classification"] = load_classification_detector()
            _cache["anomaly"] = load_anomaly_detector()
            _cache["fuzzy"] = RiskEngine()
        return _cache["classification"], _cache["anomaly"], _cache["fuzzy"]


def _align(sample: Dict[str, Any], feature_names: List[str]) -> Tuple[Dict[str, float], int]:
    aligned: Dict[str, float] = {}
    defaulted = 0
    for name in feature_names:
        try:
            value = float(sample.get(name))
        except (TypeError, ValueError):
            value = math.nan
        if not math.isfinite(value):
            value = 0.0
            defaulted += 1
        aligned[name] = value
    return aligned, defaulted


def anomaly_threshold() -> float:
    """Raw reconstruction-error decision threshold of the Phase 4 detector.

    Read from the saved artifact (never hard-coded). This value is in RAW
    ``reconstruction_error`` units, where the detector's own decision is
    ``is_anomalous == (reconstruction_error > anomaly_threshold())``. Callers
    comparing against the NORMALISED ``anomaly_score`` must use
    :func:`anomaly_score_threshold` instead - mixing the two units is a bug
    (see the regression tests).
    """
    _, anomaly, _ = _components()
    try:
        return float(anomaly.threshold)
    except (TypeError, ValueError, AttributeError):
        return math.nan


def anomaly_score_threshold() -> float:
    """Same decision boundary as :func:`anomaly_threshold`, in [0, 1] score space.

    The detector flags a flow when its RAW reconstruction error exceeds
    ``detector.threshold``. ``anomaly_score`` is the monotone normalised stretch
    ``clip((error - lo)/(hi - lo), 0, 1)``, so the identical boundary expressed
    in score units is ``normalizer.normalize([threshold])[0]``. Because the
    stretch is strictly monotone at this interior point,

        anomaly_score > anomaly_score_threshold()
            ==  reconstruction_error > anomaly_threshold()
            ==  detector.predict_one(...)["is_anomalous"]

    (verified sample-exactly against the saved validation scores).
    """
    _, anomaly, _ = _components()
    try:
        return float(anomaly.normalizer.normalize([float(anomaly.threshold)])[0])
    except (TypeError, ValueError, AttributeError, IndexError):
        return math.nan


def analyze(features: Dict[str, Any]) -> Dict[str, Any]:
    """Run the Phase 3/4/5 detectors over a MODEL-SPACE (scaled) feature dict.

    ``features`` must already be in the Phase 2 model contract (41 scaled
    values, standardscaler units, contract feature order). Raw dataset-space
    inputs must be transformed first - the API route uses
    :func:`analyze_raw`; the monitoring path transforms via
    ``monitoring.feature_adapter.adapt_window``. Missing model-space features
    are defaulted to 0.0 and counted.
    """
    sample = dict(features or {})
    classification, anomaly, fuzzy = _components()
    rf_sample, rf_defaulted = _align(sample, classification.feature_names)
    ae_sample, ae_defaulted = _align(sample, anomaly.feature_names)
    rf_pred = classification.predict_one(rf_sample)
    # One forward pass: explain_one returns the same prediction fields as
    # predict_one plus model-scaled per-feature reconstruction attribution.
    ae_pred = anomaly.explain_one(ae_sample)
    probability = float(rf_pred["malicious_probability"])
    score = float(ae_pred["anomaly_score"])
    threshold = anomaly_score_threshold()
    initial = fuzzy.compute(probability, score)
    return {
        "malicious_probability": probability,
        # Already produced by the Phase 3 classifier; published so the UI can
        # show the confidence behind the known-threat decision.
        "benign_probability": float(rf_pred["benign_probability"]),
        "confidence": float(rf_pred["confidence"]),
        "classification": str(rf_pred["predicted_binary_label"]),
        "anomaly_score": score,
        # Already produced by the Phase 4 detector; the anomaly flag is derived
        # from reconstruction_error > threshold and is NOT proof of malice.
        "reconstruction_error": float(ae_pred["reconstruction_error"]),
        "is_anomalous": bool(ae_pred["is_anomalous"]),
        "anomaly_score_threshold": threshold if math.isfinite(threshold) else None,
        "anomaly_explanation": {
            "feature_space": "model_scaled",
            "total_squared_error": float(ae_pred.get("total_squared_error", 0.0)),
            "top_contributors": list(ae_pred.get("top_contributors") or []),
            "disclaimer": str(ae_pred.get("disclaimer") or ""),
        },
        "initial_risk_score": float(initial.risk_score),
        "initial_risk_category": str(initial.risk_level),
        "missing_feature_count": max(rf_defaulted, ae_defaulted),
    }


def analyze_raw(features: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze a RAW dataset-space feature mapping from the API.

    Applies the fitted Phase 2 preprocessing exactly once (impute missing /
    invalid values with the contract defaults, then the Phase 2
    ``StandardScaler`` in contract feature order) before scoring, so the
    deployed models receive the same model-space contract they were trained on.
    ``missing_feature_count`` reports the features that were absent or invalid
    in the request.
    """
    from monitoring.feature_adapter import transform_feature_dict

    adapted = transform_feature_dict(dict(features or {}))
    result = analyze(adapted.model)
    result["missing_feature_count"] = int(adapted.availability.get("missing_count", 0))
    return result
