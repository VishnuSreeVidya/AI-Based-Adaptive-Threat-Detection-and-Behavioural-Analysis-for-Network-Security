from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

__all__ = ["MonitorLimits"]


@dataclass
class MonitorLimits:
    sampling_interval: float = 0.1
    max_events_per_second: int = 1000
    max_in_memory_events: int = 10000
    max_log_size_mb: int = 10
    max_runtime_seconds: float | None = None
    retention_limit: int = 1000

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sampling_interval": self.sampling_interval,
            "max_events_per_second": self.max_events_per_second,
            "max_in_memory_events": self.max_in_memory_events,
            "max_log_size_mb": self.max_log_size_mb,
            "max_runtime_seconds": self.max_runtime_seconds,
            "retention_limit": self.retention_limit,
        }
