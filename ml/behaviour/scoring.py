from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Tuple

import numpy as np

from ml.behaviour.baseline import BehaviourBaseline, DEFAULT_BASELINE_PATH
from ml.behaviour.deviation import compute_feature_deviations
from ml.behaviour.validation import BEHAVIOUR_NUMERIC_FIELDS, validate_features

__all__ = ["BehaviourDeviationResult", "BehaviourScorer", "compare", "CATEGORY_THRESHOLDS"]


CATEGORY_THRESHOLDS = {"LOW": 20.0, "MEDIUM": 50.0}


class BehaviourDeviationResult:
    def __init__(self, data: Dict[str, Any]):
        self.data = data

    def to_dict(self) -> Dict[str, Any]:
        return self.data


class BehaviourScorer:
    def __init__(self, baseline: BehaviourBaseline | None = None, baseline_path: str | None = None):
        if baseline is not None:
            self.baseline = baseline
        else:
            bp = baseline_path or DEFAULT_BASELINE_PATH
            self.baseline = BehaviourBaseline.load(bp)

    def compare(self, current_features: Dict[str, Any], scenario_id: str = "unknown") -> BehaviourDeviationResult:
        vf = validate_features(current_features)
        fdev = compute_feature_deviations(self.baseline.baseline, vf)
        contributions: List[Tuple[str, float]] = []
        for k, d in fdev.items():
            contributions.append((k, float(d["normalized_deviation"])))
        contributions.sort(key=lambda x: x[1], reverse=True)
        if contributions:
            nds = np.array([c[1] for c in contributions], dtype=float)
            overall = float(np.mean(nds)) * 25.0  # scale to 0-100
        else:
            overall = 0.0
        if overall < 0.0:
            overall = 0.0
        if overall > 100.0:
            overall = 100.0
        if overall < CATEGORY_THRESHOLDS["LOW"]:
            cat = "LOW"
        elif overall < CATEGORY_THRESHOLDS["MEDIUM"]:
            cat = "MEDIUM"
        else:
            cat = "HIGH"
        top = [{"feature": f, "contribution": float(c)} for f, c in contributions[:3]]
        data = {
            "baseline_id": self.baseline.baseline_id,
            "scenario_id": scenario_id,
            "overall_deviation_score": float(overall),
            "deviation_category": cat,
            "feature_deviations": fdev,
            "top_contributors": top,
        }
        return BehaviourDeviationResult(data)


def compare(current_features: Dict[str, Any], baseline: BehaviourBaseline | None = None, scenario_id: str = "unknown") -> BehaviourDeviationResult:
    s = BehaviourScorer(baseline=baseline)
    return s.compare(current_features, scenario_id=scenario_id)
