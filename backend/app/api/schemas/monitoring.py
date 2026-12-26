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


class SourceRequest(BaseModel):
    source_type: Literal["controlled", "replay"] = "controlled"
    replay_file: str | None = None


class ActionRequest(BaseModel):
    """User decision for one monitoring window.

    Validation of the window id, the action value and the risk/category
    combination happens in the service layer so every invalid combination
    is rejected with HTTP 400 (not silently accepted).
    """

    window_id: str = ""
    action: str = ""


class VerifyRequest(BaseModel):
    """Single verification re-analysis request for one monitoring window."""

    window_id: str = ""
    action: str = "VERIFY"


class AlertLifecycleRequest(BaseModel):
    """Human lifecycle action for a behaviour-change alert."""

    actor: str = "dashboard-user"
    reason: str = ""
    note: str = ""
