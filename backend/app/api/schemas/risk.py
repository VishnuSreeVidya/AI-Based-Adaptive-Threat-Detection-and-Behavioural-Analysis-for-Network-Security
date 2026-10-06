from __future__ import annotations
from typing import List
from pydantic import BaseModel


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
