from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ml.risk.explainability import build_override_reason, build_reasons, build_trace
from ml.risk.refinement import (
    RefinementConfig,
    RefinedRiskResult,
    compute_refined_risk,
)
from ml.risk.validation import validate_anomaly_score, validate_prob, validate_range

__all__ = ["DecisionConfig", "DecisionResult", "AdaptiveRiskDecision"]


@dataclass
class DecisionConfig:
    low_thresh: float = 30.0
    high_thresh: float = 70.0
    max_behavioural_adjustment: float = 30.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "low_thresh": self.low_thresh,
            "high_thresh": self.high_thresh,
            "max_behavioural_adjustment": self.max_behavioural_adjustment,
        }


@dataclass
class DecisionResult:
    initial_risk_score: float
    behaviour_deviation_score: float
    behavioural_adjustment: float
    refined_risk_score: float
    risk_category: str
    decision: str
    reasons: List[str]
    decision_trace: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "initial_risk_score": self.initial_risk_score,
            "behaviour_deviation_score": self.behaviour_deviation_score,
            "behavioural_adjustment": self.behavioural_adjustment,
            "refined_risk_score": self.refined_risk_score,
            "risk_category": self.risk_category,
            "decision": self.decision,
            "reasons": self.reasons,
            "decision_trace": self.decision_trace,
        }


class AdaptiveRiskDecision:
    def __init__(self, config: DecisionConfig | None = None):
        self.cfg = config or DecisionConfig()

    def decide(
        self,
        initial_risk_score: float,
        malicious_probability: float,
        anomaly_score: float,
        behaviour_deviation_score: float,
        deviation_category: str | None = None,
        top_contributors: List[Dict[str, Any]] | None = None,
        behavioural_evidence: Dict[str, Any] | None = None,
    ) -> DecisionResult:
        mp = validate_prob(malicious_probability)
        an = validate_anomaly_score(anomaly_score)
        ir = validate_range(initial_risk_score, 0.0, 100.0, "initial_risk_score")
        bd = validate_range(behaviour_deviation_score, 0.0, 100.0, "behaviour_deviation_score")

        rcfg = RefinementConfig(max_behavioural_adjustment=self.cfg.max_behavioural_adjustment, low_thresh=self.cfg.low_thresh, high_thresh=self.cfg.high_thresh)
        rres = compute_refined_risk(ir, bd, rcfg)

        # Deterministic rationale for the override below, captured before the
        # refined score is clamped so the reason reflects the trigger value.
        override_reason = build_override_reason(
            mp, an, rres.refined_risk_score, self.cfg.high_thresh
        )

        # Override for high-confidence malicious case
        if mp > 0.9 or an > 0.9 or rres.refined_risk_score >= self.cfg.high_thresh:
            if rres.refined_risk_score < self.cfg.high_thresh:
                rr_final = self.cfg.high_thresh
            else:
                rr_final = rres.refined_risk_score
            cat = "HIGH"
            dec = "BLOCK"
            rres.refined_risk_score = rr_final  # keep bounded
        elif rres.refined_risk_score < self.cfg.low_thresh:
            cat = "LOW"
            dec = "ALLOW"
        elif rres.refined_risk_score < self.cfg.high_thresh:
            cat = "MEDIUM"
            dec = "ALERT/VERIFY/RESTRICT"
        else:
            cat = "HIGH"
            dec = "BLOCK"

        reasons = build_reasons(mp, an, bd, top_contributors)
        if override_reason:
            reasons.append(override_reason)
        data = {
            "initial_risk_score": rres.initial_risk_score,
            "behaviour_deviation_score": rres.behaviour_deviation_score,
            "behavioural_adjustment": rres.behavioural_adjustment,
            "refined_risk_score": rres.refined_risk_score,
            "risk_category": cat,
            "decision": dec,
            "reasons": reasons,
        }
        trace = build_trace(data)
        return DecisionResult(
            initial_risk_score=rres.initial_risk_score,
            behaviour_deviation_score=rres.behaviour_deviation_score,
            behavioural_adjustment=rres.behavioural_adjustment,
            refined_risk_score=rres.refined_risk_score,
            risk_category=cat,
            decision=dec,
            reasons=reasons,
            decision_trace=trace,
        )
