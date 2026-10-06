from __future__ import annotations
from pydantic import BaseModel


class StatusResponse(BaseModel):
    state: str
    events_count: int
    results_count: int
