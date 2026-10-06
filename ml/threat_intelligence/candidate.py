from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional

from ml.threat_intelligence.models import VerificationState

__all__ = ["ThreatCandidate"]


@dataclass
class ThreatCandidate:
    candidate_id: str
    source: str
    timestamp: float
    evidence: Dict[str, Any] = field(default_factory=dict)
    risk_scores: Dict[str, Any] = field(default_factory=dict)
    behaviour_scores: Dict[str, Any] = field(default_factory=dict)
    features: Dict[str, Any] = field(default_factory=dict)
    monitoring_window: str | None = None
    status: VerificationState = VerificationState.ANOMALY
    observation_count: int = 1
    first_seen: float | None = None
    last_seen: float | None = None
    max_risk: float = 0.0
    avg_risk: float = 0.0

    def __post_init__(self):
        if self.first_seen is None:
            self.first_seen = self.timestamp
        if self.last_seen is None:
            self.last_seen = self.timestamp

    @staticmethod
    def new(source: str, evidence: Dict[str, Any] | None = None) -> "ThreatCandidate":
        cid = str(uuid.uuid4())[:8]
        return ThreatCandidate(candidate_id=cid, source=source, timestamp=time.time(), evidence=evidence or {})

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    def update_observation(self, evidence: Dict[str, Any] | None = None, risk: float = 0.0):
        self.observation_count += 1
        self.last_seen = time.time()
        if evidence:
            self.evidence.update(evidence)
        if risk > self.max_risk:
            self.max_risk = risk
        self.avg_risk = (self.avg_risk + risk) / 2.0
