from __future__ import annotations

from typing import Iterator

from monitoring.events import TelemetryEvent
from monitoring.source import MonitoringSource

__all__ = ["LocalNetworkMonitoringSource"]


class LocalNetworkMonitoringSource(MonitoringSource):
    def __init__(self, enabled: bool = False):
        self.enabled = enabled

    def iter_events(self) -> Iterator[TelemetryEvent]:
        if not self.enabled:
            return
            yield  # pragma: no cover
        return
        yield  # pragma: no cover

    def close(self) -> None:
        pass
