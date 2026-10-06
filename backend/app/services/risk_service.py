from __future__ import annotations
from typing import Any, Dict
from ml.risk.decision import AdaptiveRiskDecision


def evaluate(req: Dict[str, Any]) -> Dict[str, Any]:
    d = AdaptiveRiskDecision()
    res = d.decide(
        initial_risk_score=req.get("initial_risk_score", 0.0),
        malicious_probability=req.get("malicious_probability", 0.1),
        anomaly_score=req.get("anomaly_score", 0.1),
        behaviour_deviation_score=req.get("behaviour_deviation_score", 5.0),
    )
    return res.to_dict()
