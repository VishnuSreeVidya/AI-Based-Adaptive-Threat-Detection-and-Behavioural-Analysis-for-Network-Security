from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

__all__ = ["build_reasons", "build_trace", "build_override_reason"]


def build_reasons(
    malicious_probability: float,
    anomaly_score: float,
    behaviour_deviation_score: float,
    top_contributors: List[Dict[str, Any]] | None = None,
) -> List[str]:
    reasons: List[str] = []
    if malicious_probability > 0.7:
        reasons.append("high malicious probability")
    if anomaly_score > 0.7:
        reasons.append("high anomaly score")
    if behaviour_deviation_score > 50.0:
        reasons.append("high behavioural deviation")
    if top_contributors:
        for tc in top_contributors[:3]:
            feat = str(tc.get("feature", ""))
            if "file" in feat and tc.get("contribution", 0) > 0.5:
                reasons.append("unusual file activity")
            if ("data_volume" in feat or "bytes" in feat) and tc.get("contribution", 0) > 0.5:
                reasons.append("unusual data volume")
            if ("connection" in feat or "destination" in feat) and tc.get("contribution", 0) > 0.5:
                reasons.append("unusual connection activity")
            if "failed_login" in feat and tc.get("contribution", 0) > 0.5:
                reasons.append("failed login activity")
            if "new_destination" in feat and tc.get("contribution", 0) > 0.5:
                reasons.append("new destination activity")
    if not reasons:
        reasons.append("low combined evidence")
    return reasons


def build_trace(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "initial_risk_score": data.get("initial_risk_score"),
        "behaviour_deviation_score": data.get("behaviour_deviation_score"),
        "behavioural_adjustment": data.get("behavioural_adjustment"),
        "refined_risk_score": data.get("refined_risk_score"),
        "risk_category": data.get("risk_category"),
        "decision": data.get("decision"),
        "reasons": data.get("reasons", []),
    }


def build_override_reason(
    malicious_probability: float,
    anomaly_score: float,
    refined_risk_score: float,
    high_thresh: float,
) -> Optional[str]:
    """Deterministic rationale for the high-confidence HIGH/BLOCK override.

    Mirrors the override condition in ``AdaptiveRiskDecision.decide``: the
    override fires when ``malicious_probability > 0.9``, ``anomaly_score > 0.9``
    or the refined risk score already reaches ``high_thresh``. Only the
    sub-conditions that actually fired are listed, so the explanation always
    matches the trigger. Returns ``None`` when no override condition is met.
    """
    triggers: List[str] = []
    if malicious_probability > 0.9:
        triggers.append(f"malicious probability {malicious_probability:.3f} > 0.9")
    if anomaly_score > 0.9:
        triggers.append(f"anomaly score {anomaly_score:.3f} > 0.9")
    if refined_risk_score >= high_thresh:
        triggers.append(
            f"refined risk score {refined_risk_score:.1f} >= {high_thresh:.1f}"
        )
    if not triggers:
        return None
    return "high-confidence override to HIGH risk: " + "; ".join(triggers)
