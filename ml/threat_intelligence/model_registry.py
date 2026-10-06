from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List

from ml.behaviour.serialization import save_json, load_json

__all__ = ["ModelRegistry"]


class ModelRegistry:
    def __init__(self):
        self.models: List[Dict[str, Any]] = []
        self.active = None

    def register_candidate(self, metrics: Dict[str, Any] | None = None) -> Dict[str, Any]:
        m = {
            "model_id": f"m{int(time.time()*1000)}",
            "status": "CANDIDATE",
            "metrics": metrics or {},
            "created_at": time.time(),
        }
        self.models.append(m)
        return m

    def approve(self, model_id: str) -> None:
        for m in self.models:
            if m["model_id"] == model_id:
                m["status"] = "VALIDATED"

    def activate(self, model_id: str) -> None:
        for m in self.models:
            if m["model_id"] == model_id:
                m["status"] = "ACTIVE"
                self.active = m
                break

    def active_model(self) -> Dict[str, Any] | None:
        return self.active
