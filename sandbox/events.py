from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional

__all__ = ["BehaviourEvent", "BehaviourFeatures"]


@dataclass
class BehaviourEvent:
    event_type: str
    timestamp: float
    process_name: str = "sim"
    file_operation: Optional[str] = None
    file_count: int = 0
    bytes_read: int = 0
    bytes_written: int = 0
    connection_count: int = 0
    failed_login_count: int = 0
    destination_count: int = 0
    new_destination_count: int = 0
    device_change: int = 0
    access_frequency: int = 0
    duration: float = 0.0
    data_volume: int = 0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        for k in ("file_count", "bytes_read", "bytes_written", "connection_count",
                  "failed_login_count", "destination_count", "new_destination_count",
                  "device_change", "access_frequency"):
            d[k] = int(d[k])
        for k in ("duration", "data_volume"):
            d[k] = int(d[k]) if k == "data_volume" else float(d[k])
        return d


@dataclass
class BehaviourFeatures:
    scenario_id: str
    file_count: int
    bytes_read: int
    bytes_written: int
    data_volume: int
    connection_count: int
    failed_login_count: int
    new_destination_count: int
    destination_count: int
    access_frequency: int
    duration: float
    behaviour_features: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
