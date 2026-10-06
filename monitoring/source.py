from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator

from monitoring.events import TelemetryEvent

__all__ = ["MonitoringSource"]


class MonitoringSource(ABC):
    @abstractmethod
    def iter_events(self) -> Iterator[TelemetryEvent]:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        pass
