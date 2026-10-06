from __future__ import annotations
from typing import Any, Dict, List
from pydantic import BaseModel


class ThreatResponse(BaseModel):
    candidates: List[Dict[str, Any]] = []
    verified: List[Dict[str, Any]] = []
