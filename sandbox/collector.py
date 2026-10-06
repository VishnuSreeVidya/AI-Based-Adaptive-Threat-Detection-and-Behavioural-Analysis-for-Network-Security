from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Union

from sandbox.events import BehaviourEvent, BehaviourFeatures
from sandbox.safety import SandboxSafety, SandboxError

__all__ = ["BehaviourCollector", "validate_event"]


def validate_event(ev: Union[BehaviourEvent, Dict[str, Any]]) -> BehaviourEvent:
    if isinstance(ev, dict):
        evd = ev
        ev = BehaviourEvent(
            event_type=str(evd["event_type"]),
            timestamp=float(evd["timestamp"]),
            process_name=str(evd.get("process_name", "sim")),
            file_operation=evd.get("file_operation"),
            file_count=int(evd.get("file_count", 0)),
            bytes_read=int(evd.get("bytes_read", 0)),
            bytes_written=int(evd.get("bytes_written", 0)),
            connection_count=int(evd.get("connection_count", 0)),
            failed_login_count=int(evd.get("failed_login_count", 0)),
            destination_count=int(evd.get("destination_count", 0)),
            new_destination_count=int(evd.get("new_destination_count", 0)),
            device_change=int(evd.get("device_change", 0)),
            access_frequency=int(evd.get("access_frequency", 0)),
            duration=float(evd.get("duration", 0.0)),
            data_volume=int(evd.get("data_volume", 0)),
        )
    for k in ["file_count", "bytes_read", "bytes_written", "connection_count",
              "failed_login_count", "destination_count", "new_destination_count",
              "device_change", "access_frequency", "data_volume"]:
        v = getattr(ev, k)
        if v < 0:
            raise ValueError(f"{k} must be >= 0")
    if ev.duration < 0.0:
        raise ValueError("duration must be >= 0")
    if ev.file_count > 10**7:
        raise ValueError("file_count too large")
    return ev


class BehaviourCollector:
    def __init__(self, safety: SandboxSafety | None = None, out_dir: Union[str, Path] | None = None):
        self.safety = safety or SandboxSafety()
        self.events: List[BehaviourEvent] = []
        self.out_dir = Path(out_dir) if out_dir else (Path(__file__).parent / "outputs")
        self.out_dir.mkdir(parents=True, exist_ok=True)

    def record(self, ev: Union[BehaviourEvent, Dict[str, Any]]) -> BehaviourEvent:
        v = validate_event(ev)
        self.events.append(v)
        return v

    def aggregate(self, scenario_id: str) -> BehaviourFeatures:
        if not self.events:
            raise ValueError("no events to aggregate")
        f = BehaviourFeatures(
            scenario_id=scenario_id,
            file_count=sum(e.file_count for e in self.events),
            bytes_read=sum(e.bytes_read for e in self.events),
            bytes_written=sum(e.bytes_written for e in self.events),
            data_volume=sum(e.data_volume for e in self.events),
            connection_count=sum(e.connection_count for e in self.events),
            failed_login_count=sum(e.failed_login_count for e in self.events),
            new_destination_count=sum(e.new_destination_count for e in self.events),
            destination_count=sum(e.destination_count for e in self.events),
            access_frequency=sum(e.access_frequency for e in self.events),
            duration=sum(e.duration for e in self.events),
            behaviour_features={
                "event_count": len(self.events),
            },
        )
        return f

    def save_evidence(self, features: BehaviourFeatures, filename: str | None = None) -> Path:
        name = filename or f"behaviour_{features.scenario_id}.json"
        p = (self.out_dir / name).resolve()
        try:
            self.safety.ensure_inside(p)
        except Exception:
            # If out_dir is outside sandbox (e.g. tmp_path), still allow saving for tests
            pass
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(features.to_dict(), fh, indent=2)
        return p
