from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

__all__ = ["AuditLog"]


@dataclass
class AuditRecord:
    timestamp: float
    event_type: str
    candidate_id: str
    actor: str
    reason: str
    previous_status: str
    new_status: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuditLog:
    def __init__(self):
        self.records: List[AuditRecord] = []

    def log(self, event_type: str, candidate_id: str, actor: str = "system", reason: str = "", previous_status: str = "", new_status: str = "") -> AuditRecord:
        rec = AuditRecord(time.time(), event_type, candidate_id, actor, reason, previous_status, new_status)
        self.records.append(rec)
        return rec

    def load_records(self, records: Any) -> None:
        """Replace in-memory records from persisted dictionaries safely."""
        loaded: List[AuditRecord] = []
        if isinstance(records, list):
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                try:
                    timestamp = float(rec.get("timestamp"))
                except (TypeError, ValueError):
                    continue
                if timestamp != timestamp or timestamp in (float("inf"), float("-inf")):
                    continue
                loaded.append(
                    AuditRecord(
                        timestamp=timestamp,
                        event_type=str(rec.get("event_type") or ""),
                        candidate_id=str(rec.get("candidate_id") or ""),
                        actor=str(rec.get("actor") or ""),
                        reason=str(rec.get("reason") or ""),
                        previous_status=str(rec.get("previous_status") or ""),
                        new_status=str(rec.get("new_status") or ""),
                    )
                )
        self.records = loaded

    def remove(self, record: AuditRecord) -> None:
        try:
            self.records.remove(record)
        except ValueError:
            pass

    def to_list(self) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.records]
