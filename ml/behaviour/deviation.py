from __future__ import annotations

from typing import Any, Dict, List, Tuple

import numpy as np

from ml.behaviour.validation import validate_features, BEHAVIOUR_NUMERIC_FIELDS

__all__ = ["compute_feature_deviations", "normalized_deviation"]


def normalized_deviation(current: float, mean: float, std: float) -> float:
    if std <= 1e-12:
        if abs(current - mean) <= 1e-12:
            return 0.0
        return 1.0
    z = abs(current - mean) / std
    if z != z or z == float("inf"):
        return 0.0
    return float(z)


def compute_feature_deviations(baseline: Dict[str, Any], current_features: Dict[str, Any], keys: List[str] | None = None) -> Dict[str, Dict[str, float]]:
    keys = keys or BEHAVIOUR_NUMERIC_FIELDS
    vf = validate_features(current_features, required=keys)
    base_feats = baseline.get("baseline", baseline).get("features", baseline.get("features", {}))
    out: Dict[str, Dict[str, float]] = {}
    for k in keys:
        if k not in base_feats:
            continue
        b = base_feats[k]
        mean = float(b.get("mean", 0.0))
        std = float(b.get("std", 0.0))
        cur = float(vf[k])
        diff = abs(cur - mean)
        nd = normalized_deviation(cur, mean, std)
        out[k] = {
            "baseline_mean": mean,
            "current_value": cur,
            "absolute_difference": diff,
            "normalized_deviation": nd,
        }
    return out
