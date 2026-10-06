from __future__ import annotations

import time
from typing import Iterator, List

from monitoring.events import TelemetryEvent
from monitoring.source import MonitoringSource

__all__ = ["SyntheticMonitoringSource"]


class SyntheticMonitoringSource(MonitoringSource):
    def __init__(self, events: List[TelemetryEvent] | None = None, seed: int = 42):
        self.events = events or self._default_events()
        self._i = 0

    def _default_events(self) -> List[TelemetryEvent]:
        ts = time.time()
        return [
            TelemetryEvent(timestamp=ts, source="synthetic", event_type="connection_created", protocol="TCP", packet_count=1, byte_count=100),
            TelemetryEvent(timestamp=ts + 0.01, source="synthetic", event_type="connection_closed", protocol="TCP", packet_count=2, byte_count=200),
        ]

    def iter_events(self) -> Iterator[TelemetryEvent]:
        for e in self.events:
            yield e
        self._i += len(self.events)

    def close(self) -> None:
        pass
