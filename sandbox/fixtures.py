from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Dict, List

from sandbox.events import BehaviourEvent
from sandbox.safety import SandboxSafety, SandboxError

__all__ = ["ControlledFixtures", "SCENARIOS"]


class ControlledFixtures:
    def __init__(self, safety: SandboxSafety | None = None):
        self.safety = safety or SandboxSafety()
        self.runtime = self.safety.allowed_root / "runtime"
        self.runtime.mkdir(parents=True, exist_ok=True)

    def _safe_write(self, relname: str, data: bytes = b"test") -> Path:
        p = (self.runtime / relname).resolve()
        self.safety.ensure_inside(p)
        self.safety.reject_executable(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def normal(self) -> List[BehaviourEvent]:
        ts = time.time()
        self._safe_write("normal_test.txt", b"ok")
        return [
            BehaviourEvent(event_type="file_read", timestamp=ts, file_count=1, bytes_read=2),
            BehaviourEvent(event_type="file_write", timestamp=ts + 0.001, file_count=1, bytes_written=2),
        ]

    def high_file_activity(self) -> List[BehaviourEvent]:
        ts = time.time()
        for i in range(5):
            self._safe_write(f"hfa_{i}.txt", b"x" * 10)
        return [BehaviourEvent(event_type="bulk_file_ops", timestamp=ts, file_count=5, bytes_read=50, bytes_written=50, access_frequency=5)]

    def high_data_volume(self) -> List[BehaviourEvent]:
        ts = time.time()
        blob = b"a" * 1024
        for i in range(4):
            self._safe_write(f"hdv_{i}.bin", blob)
        return [BehaviourEvent(event_type="bulk_data", timestamp=ts, file_count=4, bytes_read=4096, bytes_written=4096, data_volume=4096)]

    def high_connection_activity(self) -> List[BehaviourEvent]:
        ts = time.time()
        return [BehaviourEvent(event_type="conn_sim", timestamp=ts, connection_count=10, destination_count=3)]

    def failed_login_activity(self) -> List[BehaviourEvent]:
        ts = time.time()
        return [BehaviourEvent(event_type="auth_sim", timestamp=ts, failed_login_count=5)]

    def new_destination(self) -> List[BehaviourEvent]:
        ts = time.time()
        return [BehaviourEvent(event_type="dest_sim", timestamp=ts, new_destination_count=2, destination_count=2)]

    def multi_factor_suspicious(self) -> List[BehaviourEvent]:
        ts = time.time()
        evs = []
        evs.extend(self.high_file_activity())
        evs.append(BehaviourEvent(event_type="conn_sim", timestamp=ts + 0.01, connection_count=5, new_destination_count=1))
        evs.append(BehaviourEvent(event_type="auth_sim", timestamp=ts + 0.02, failed_login_count=3))
        return evs

    def generate_all(self) -> Dict[str, List[BehaviourEvent]]:
        return {
            "NORMAL_BEHAVIOUR": self.normal(),
            "HIGH_FILE_ACTIVITY": self.high_file_activity(),
            "HIGH_DATA_VOLUME": self.high_data_volume(),
            "HIGH_CONNECTION_ACTIVITY": self.high_connection_activity(),
            "FAILED_LOGIN_ACTIVITY": self.failed_login_activity(),
            "NEW_DESTINATION": self.new_destination(),
            "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR": self.multi_factor_suspicious(),
        }


SCENARIOS = [
    "NORMAL_BEHAVIOUR",
    "HIGH_FILE_ACTIVITY",
    "HIGH_DATA_VOLUME",
    "HIGH_CONNECTION_ACTIVITY",
    "FAILED_LOGIN_ACTIVITY",
    "NEW_DESTINATION",
    "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR",
]
