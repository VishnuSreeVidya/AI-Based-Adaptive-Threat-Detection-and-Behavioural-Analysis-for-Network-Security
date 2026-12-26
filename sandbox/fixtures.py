from __future__ import annotations

import json
import os
import random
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

    # ------------------------------------------------------------------
    # Deterministic synthetic normal samples for the Phase 7 baseline.
    #
    # These samples are SYNTHETIC, not captured real-world behaviour. They
    # exist only to give the normal baseline a realistic spread (non-zero
    # standard deviation) inside this controlled research system. They
    # never write files and never use suspicious event types.
    # ------------------------------------------------------------------
    def normal_baseline_samples(
        self, count: int = 48, seed: int = 20260101
    ) -> List[List[BehaviourEvent]]:
        """Return varied normal event lists for baseline building.

        Deterministic for a fixed ``seed`` and ``count``. Each sample has
        2-8 normal events whose summed values match one internally
        consistent observation:

        * ``data_volume`` is network-transferred data, separate from local
          file bytes (matches Phase 14 monitoring mapping).
        * ``failed_login_count``, ``new_destination_count`` and
          ``device_change`` are always 0 in normal behaviour.
        * ``destination_count`` is 0 when there are no connections and is
          never larger than ``connection_count``.

        Range assumptions (synthetic, matched to the controlled monitoring
        NORMAL window values where possible):

        * half the samples are light sessions (small data, short duration,
          few connections);
        * half are bulk/steady sessions (data 500-4000, duration 10-100 s,
          connections 1-10) so the monitoring NORMAL window is not treated
          as an outlier.
        """
        if count < 1:
            raise ValueError("count must be >= 1")
        rng = random.Random(seed)
        half = count // 2
        samples: List[List[BehaviourEvent]] = []
        for index in range(count):
            bulk = index >= half
            n_events = rng.randint(2, 8)
            file_count = rng.randint(0, 3)
            bytes_read = rng.randint(0, 8)
            bytes_written = rng.randint(0, 8)
            access_frequency = rng.randint(1, 6)
            if bulk:
                data_volume = rng.randint(500, 4000)
                duration = round(rng.uniform(10.0, 100.0), 3)
                connection_count = rng.randint(1, 10)
                destination_count = rng.randint(1, min(3, connection_count))
            else:
                data_volume = rng.randint(0, 200)
                duration = round(rng.uniform(0.0, 5.0), 3)
                connection_count = rng.randint(0, 3)
                destination_count = rng.randint(0, connection_count)

            file_shares = self._split_int(file_count, n_events)
            read_shares = self._split_int(bytes_read, n_events)
            write_shares = self._split_int(bytes_written, n_events)
            volume_shares = self._split_int(data_volume, n_events)
            conn_shares = self._split_int(connection_count, n_events)
            dest_shares = self._split_int(destination_count, n_events)
            freq_shares = self._split_int(access_frequency, n_events)
            duration_shares = self._split_duration(duration, n_events)

            base_ts = 1_700_000_000.0 + index * 1000.0
            events: List[BehaviourEvent] = []
            for j in range(n_events):
                if file_shares[j] > 0 and read_shares[j] > 0:
                    event_type = "file_read"
                elif file_shares[j] > 0 and write_shares[j] > 0:
                    event_type = "file_write"
                else:
                    event_type = "data"
                events.append(
                    BehaviourEvent(
                        event_type=event_type,
                        timestamp=base_ts + j * 0.001,
                        file_count=file_shares[j],
                        bytes_read=read_shares[j],
                        bytes_written=write_shares[j],
                        data_volume=volume_shares[j],
                        connection_count=conn_shares[j],
                        failed_login_count=0,
                        destination_count=dest_shares[j],
                        new_destination_count=0,
                        device_change=0,
                        access_frequency=freq_shares[j],
                        duration=duration_shares[j],
                    )
                )
            samples.append(events)
        return samples

    @staticmethod
    def _split_int(total: int, parts: int) -> List[int]:
        """Split a non-negative integer into ``parts`` parts with an exact sum."""
        base, remainder = divmod(int(total), parts)
        return [base + (1 if i < remainder else 0) for i in range(parts)]

    @staticmethod
    def _split_duration(total: float, parts: int) -> List[float]:
        """Split a non-negative float into ``parts`` parts with an exact sum."""
        base = total / parts
        values = [base] * (parts - 1)
        values.append(total - base * (parts - 1))
        return values


SCENARIOS = [
    "NORMAL_BEHAVIOUR",
    "HIGH_FILE_ACTIVITY",
    "HIGH_DATA_VOLUME",
    "HIGH_CONNECTION_ACTIVITY",
    "FAILED_LOGIN_ACTIVITY",
    "NEW_DESTINATION",
    "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR",
]
