from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np

from ml.risk.membership import RISK_MF, fuzzify_anom, fuzzify_prob
from ml.risk.rules import evaluate_rules
from ml.risk.validation import validate_anomaly_score, validate_prob

__all__ = ["RiskResult", "RiskEngine"]


@dataclass
class RiskResult:
    known_threat_probability: float
    anomaly_score: float
    risk_score: float
    risk_level: str
    risk_factors: List[str]
    explanation: str


class RiskEngine:
    def __init__(self, universe_low: float = 0.0, universe_high: float = 100.0, resolution: int = 1001):
        self.universe_low = universe_low
        self.universe_high = universe_high
        self.resolution = resolution
        self.x = np.linspace(universe_low, universe_high, resolution)

    def _centroid(self, f_low: float, f_med: float, f_high: float) -> float:
        mu = np.zeros_like(self.x, dtype=float)
        if f_low > 0:
            mu = np.maximum(mu, f_low * RISK_MF["LOW"](self.x))
        if f_med > 0:
            mu = np.maximum(mu, f_med * RISK_MF["MEDIUM"](self.x))
        if f_high > 0:
            mu = np.maximum(mu, f_high * RISK_MF["HIGH"](self.x))
        total = float(np.sum(mu))
        if total <= 1e-18:
            return 50.0
        num = float(np.sum(mu * self.x))
        return float(np.clip(num / total, self.universe_low, self.universe_high))

    def compute(self, known_threat_probability: float, anomaly_score: float) -> RiskResult:
        p = validate_prob(known_threat_probability)
        a = validate_anomaly_score(anomaly_score)
        mu_p = fuzzify_prob(p)
        mu_a = fuzzify_anom(a)
        agg = evaluate_rules(mu_p, mu_a)
        rscore = self._centroid(agg["LOW"], agg["MEDIUM"], agg["HIGH"])
        if rscore < 40.0:
            rlevel = "LOW"
        elif rscore < 70.0:
            rlevel = "MEDIUM"
        else:
            rlevel = "HIGH"
        factors = self._risk_factors(p, a, mu_p, mu_a)
        expl = self._explanation(p, a, factors)
        return RiskResult(
            known_threat_probability=float(p),
            anomaly_score=float(a),
            risk_score=float(rscore),
            risk_level=rlevel,
            risk_factors=factors,
            explanation=expl,
        )

    def _risk_factors(self, p: float, a: float, mu_p: Dict[str, float], mu_a: Dict[str, float]) -> List[str]:
        factors: List[str] = []
        if mu_p.get("HIGH", 0.0) > 0.1 or p > 0.7:
            factors.append("elevated_known_threat_probability")
        if mu_a.get("HIGH", 0.0) > 0.1 or a > 0.7:
            factors.append("elevated_anomaly_score")
        if not factors:
            factors.append("low_contributor_both")
        return factors

    def _explanation(self, p: float, a: float, factors: List[str]) -> str:
        kp_high = p > 0.5
        an_high = a > 0.5
        if kp_high and an_high:
            return "main_contributor: both (known-threat and anomaly evidence)"
        if kp_high and not an_high:
            return "main_contributor: known-threat evidence"
        if an_high and not kp_high:
            return "main_contributor: anomaly evidence"
        if p >= a + 1e-12:
            return "main_contributor: known-threat evidence"
        if a >= p + 1e-12:
            return "main_contributor: anomaly evidence"
        return "main_contributor: both (known-threat and anomaly evidence)"
