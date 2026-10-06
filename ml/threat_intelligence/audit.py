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

    def to_list(self) -> List[Dict[str, Any]]:
        return [r.to_dict() for r in self.records]
