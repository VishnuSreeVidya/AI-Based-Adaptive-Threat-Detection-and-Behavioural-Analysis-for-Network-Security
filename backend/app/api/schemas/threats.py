from __future__ import annotations

from typing import Any, Dict, List, Literal

from pydantic import BaseModel, Field


class ThreatResponse(BaseModel):
    candidates: List[Dict[str, Any]] = []
    verified: List[Dict[str, Any]] = []


class ThreatReviewRequest(BaseModel):
    action: Literal["UNDER_REVIEW", "VERIFIED_THREAT", "REJECTED", "BENIGN"]
    reason: str = Field(..., min_length=1)
    actor: str = "human"


class LearningApprovalRequest(BaseModel):
    reason: str = Field(..., min_length=1)
    actor: str = Field(..., min_length=1)
