from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Any, Dict, List

__all__ = ["MonitoringWindow"]


@dataclass
class MonitoringWindow:
    window_id: str
    events: List[Any]
    features: Dict[str, Any]
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "window_id": self.window_id,
            "events": len(self.events),
            "features": self.features,
            "timestamp": self.timestamp,
        }
