from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, asdict, field
from typing import Any, Dict

from ml.threat_intelligence.models import VerificationState

__all__ = ["ThreatCandidate"]

# Human-reviewed statuses must never be overwritten by automatic/observation updates.
HUMAN_REVIEWED_STATUSES = {
    VerificationState.UNDER_REVIEW,
    VerificationState.VERIFIED_THREAT,
    VerificationState.REJECTED,
    VerificationState.BENIGN,
}


def _coerce_float(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):
        return default
    return out


def _coerce_int(value: Any, default: int = 0) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError):
        return default
    return out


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

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ThreatCandidate":
        """Reconstruct a candidate from a persisted dict (defensive)."""
        if not isinstance(data, dict):
            raise TypeError("candidate record must be a dict")
        cid = str(data.get("candidate_id") or "").strip()
        if not cid:
            raise ValueError("candidate_id is required")
        source = str(data.get("source") or "unknown")
        timestamp = _coerce_float(data.get("timestamp"), time.time())
        status_raw = data.get("status", VerificationState.ANOMALY.value)
        try:
            status = VerificationState(status_raw)
        except Exception:
            status = VerificationState.ANOMALY

        def _dict_field(name: str) -> Dict[str, Any]:
            value = data.get(name)
            return dict(value) if isinstance(value, dict) else {}

        observation_count = _coerce_int(data.get("observation_count"), 1)
        if observation_count < 1:
            observation_count = 1
        first_seen = data.get("first_seen")
        last_seen = data.get("last_seen")
        first_seen_f = _coerce_float(first_seen, timestamp) if first_seen is not None else timestamp
        last_seen_f = _coerce_float(last_seen, timestamp) if last_seen is not None else timestamp
        max_risk = _coerce_float(data.get("max_risk"), 0.0)
        avg_risk = _coerce_float(data.get("avg_risk"), 0.0)
        monitoring_window = data.get("monitoring_window")
        if monitoring_window is not None:
            monitoring_window = str(monitoring_window)

        return cls(
            candidate_id=cid,
            source=source,
            timestamp=timestamp,
            evidence=_dict_field("evidence"),
            risk_scores=_dict_field("risk_scores"),
            behaviour_scores=_dict_field("behaviour_scores"),
            features=_dict_field("features"),
            monitoring_window=monitoring_window,
            status=status,
            observation_count=observation_count,
            first_seen=first_seen_f,
            last_seen=last_seen_f,
            max_risk=max_risk,
            avg_risk=avg_risk,
        )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    def update_observation(self, evidence: Dict[str, Any] | None = None, risk: float = 0.0):
        """Record a repeated observation (safe evidence only).

        Increments observation_count, updates last_seen, max_risk and a running
        average risk. Never changes a human-reviewed status.
        """
        self.observation_count += 1
        self.last_seen = time.time()
        if evidence and isinstance(evidence, dict):
            # Merge only safe summary fields; caller is responsible for not passing
            # raw telemetry/feature vectors/payloads.
            self.evidence.update(evidence)
        r = _coerce_float(risk, 0.0)
        if r > self.max_risk:
            self.max_risk = r
        # Preserve existing running-average semantics while handling first observation.
        if self.observation_count <= 2 and self.avg_risk == 0.0:
            self.avg_risk = r
        else:
            self.avg_risk = (self.avg_risk + r) / 2.0
