from __future__ import annotations
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class BehaviourRequest(BaseModel):
    features: Dict[str, Any] = Field(default_factory=dict)
    scenario: str = "NORMAL_BEHAVIOUR"


class BehaviourResponse(BaseModel):
    behaviour_deviation_score: float = 0.0
    category: str = "LOW"
    deviations: Dict[str, Any] = Field(default_factory=dict)


class SandboxVerifyRequest(BaseModel):
    window_id: str = ""
    candidate_id: str = ""
    scenario: str = "NORMAL_BEHAVIOUR"


class SandboxVerifyResponse(BaseModel):
    window_id: Optional[str] = None
    candidate_id: Optional[str] = None
    scenario: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    candidate: Optional[Dict[str, Any]] = None
