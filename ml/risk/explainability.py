from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

__all__ = ["build_reasons", "build_trace"]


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
