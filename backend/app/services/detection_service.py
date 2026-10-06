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


def analyze(features: Dict[str, Any]) -> Dict[str, Any]:
    sample = dict(features or {})
    classification, anomaly, fuzzy = _components()
    rf_sample, rf_defaulted = _align(sample, classification.feature_names)
    ae_sample, ae_defaulted = _align(sample, anomaly.feature_names)
    rf_pred = classification.predict_one(rf_sample)
    ae_pred = anomaly.predict_one(ae_sample)
    probability = float(rf_pred["malicious_probability"])
    score = float(ae_pred["anomaly_score"])
    initial = fuzzy.compute(probability, score)
    return {
        "malicious_probability": probability,
        "classification": str(rf_pred["predicted_binary_label"]),
        "anomaly_score": score,
        "initial_risk_score": float(initial.risk_score),
        "initial_risk_category": str(initial.risk_level),
        "missing_feature_count": max(rf_defaulted, ae_defaulted),
    }
