from __future__ import annotations
from typing import Literal
from pydantic import BaseModel

ScenarioName = Literal["NORMAL", "SUSPICIOUS", "HIGH_RISK", "ANOMALOUS"]


class StatusResponse(BaseModel):
    state: str
    events_count: int
    results_count: int


class ProcessRequest(BaseModel):
    scenario: ScenarioName = "NORMAL"
