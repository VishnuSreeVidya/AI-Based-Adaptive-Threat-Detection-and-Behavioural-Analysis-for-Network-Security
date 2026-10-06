from __future__ import annotations

from typing import Any, Dict, List
from pydantic import BaseModel, Field


class RiskRequest(BaseModel):
    initial_risk_score: float = 0.0
    malicious_probability: float = 0.1
    anomaly_score: float = 0.1
    behaviour_deviation_score: float = 5.0


class RiskResponse(BaseModel):
    initial_risk_score: float
    behaviour_deviation_score: float
    behavioural_adjustment: float
    refined_risk_score: float
    risk_category: str
    decision: str
    reasons: List[str] = Field(default_factory=list)
    decision_trace: Dict[str, Any] = Field(default_factory=dict)
