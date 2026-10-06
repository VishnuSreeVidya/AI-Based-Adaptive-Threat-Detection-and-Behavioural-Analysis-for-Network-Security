from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto

__all__ = ["MonitorState"]


class MonitorState(Enum):
    STOPPED = "STOPPED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
