from __future__ import annotations
from typing import Any, Dict, Optional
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
    # Explainability fields, computed by the existing pipeline and passed
    # through unchanged. All optional so older clients keep working.
    benign_probability: Optional[float] = None
    confidence: Optional[float] = None
    reconstruction_error: Optional[float] = None
    is_anomalous: Optional[bool] = None
    anomaly_score_threshold: Optional[float] = None
    # GCAE per-feature reconstruction attribution. Top contributors are in
    # model-scaled feature space. An anomaly is not proof of an attack.
    anomaly_explanation: Optional[Dict[str, Any]] = None
