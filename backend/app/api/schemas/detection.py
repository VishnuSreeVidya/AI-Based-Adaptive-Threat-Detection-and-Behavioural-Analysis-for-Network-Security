from __future__ import annotations
from typing import Any, Dict
from pydantic import BaseModel, Field


class DetectionRequest(BaseModel):
    features: Dict[str, Any] = Field(default_factory=dict)


class DetectionResponse(BaseModel):
    malicious_probability: float = 0.0
    classification: str = "UNKNOWN"
    anomaly_score: float = 0.0
    initial_risk_score: float = 0.0
    initial_risk_category: str = "LOW"
    missing_feature_count: int = 0
