from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional

from monitoring.errors import MonitoringValidationError

__all__ = ["TelemetryEvent"]


@dataclass
class TelemetryEvent:
    timestamp: float
    source: str
    event_type: str
    protocol: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    destination_identifier: Optional[str] = None
    packet_count: int = 0
    byte_count: int = 0
    connection_duration: float = 0.0
    connection_frequency: int = 0
    failed_connection_count: int = 0
    new_destination: int = 0
    metadata: Dict[str, Any] | None = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    @staticmethod
    def validate(ev: "TelemetryEvent") -> "TelemetryEvent":
        if ev.packet_count < 0 or ev.byte_count < 0:
            raise MonitoringValidationError("negative counts")
        if ev.connection_duration < 0:
            raise MonitoringValidationError("negative duration")
        if ev.failed_connection_count < 0:
            raise MonitoringValidationError("negative failed")
        if ev.new_destination < 0:
            raise MonitoringValidationError("negative new_dest")
        if ev.metadata is not None and "payload" in ev.metadata:
            raise MonitoringValidationError("payload field rejected")
        return ev
