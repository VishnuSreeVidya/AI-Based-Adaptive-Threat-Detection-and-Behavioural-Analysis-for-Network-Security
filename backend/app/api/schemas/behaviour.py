from __future__ import annotations
from typing import Any, Dict
from pydantic import BaseModel, Field


class BehaviourRequest(BaseModel):
    features: Dict[str, Any] = Field(default_factory=dict)
    scenario: str = "NORMAL_BEHAVIOUR"


class BehaviourResponse(BaseModel):
    behaviour_deviation_score: float = 0.0
    category: str = "LOW"
    deviations: Dict[str, Any] = Field(default_factory=dict)
