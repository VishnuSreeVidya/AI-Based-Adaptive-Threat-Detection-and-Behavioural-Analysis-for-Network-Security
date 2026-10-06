from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ml.risk.validation import (
    validate_prob,
    validate_anomaly_score,
    validate_range,
    validate_nonneg,
)

__all__ = ["RefinementConfig", "RefinedRiskResult", "compute_refined_risk"]


@dataclass
class RefinementConfig:
    max_behavioural_adjustment: float = 30.0
    low_thresh: float = 30.0
    high_thresh: float = 70.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_behavioural_adjustment": self.max_behavioural_adjustment,
            "low_thresh": self.low_thresh,
            "high_thresh": self.high_thresh,
        }


@dataclass
class RefinedRiskResult:
    initial_risk_score: float
    behaviour_deviation_score: float
    behavioural_adjustment: float
    refined_risk_score: float
    risk_category: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "initial_risk_score": self.initial_risk_score,
            "behaviour_deviation_score": self.behaviour_deviation_score,
            "behavioural_adjustment": self.behavioural_adjustment,
            "refined_risk_score": self.refined_risk_score,
            "risk_category": self.risk_category,
        }


def compute_refined_risk(
    initial_risk_score: float,
    behaviour_deviation_score: float,
    config: RefinementConfig | None = None,
) -> RefinedRiskResult:
    cfg = config or RefinementConfig()
    ir = validate_range(initial_risk_score, 0.0, 100.0, "initial_risk_score")
    bd = validate_range(behaviour_deviation_score, 0.0, 100.0, "behaviour_deviation_score")
    mb = validate_nonneg(cfg.max_behavioural_adjustment, "max_behavioural_adjustment")
    bf = bd / 100.0 if 100.0 > 0 else 0.0
    badj = bf * mb
    rr = ir + badj
    if rr < 0.0:
        rr = 0.0
    if rr > 100.0:
        rr = 100.0
    if rr < cfg.low_thresh:
        cat = "LOW"
    elif rr < cfg.high_thresh:
        cat = "MEDIUM"
    else:
        cat = "HIGH"
    return RefinedRiskResult(
        initial_risk_score=ir,
        behaviour_deviation_score=bd,
        behavioural_adjustment=badj,
        refined_risk_score=rr,
        risk_category=cat,
    )
