from __future__ import annotations

from typing import Any, Dict, Optional

from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.models import VerificationState

__all__ = ["VerificationEngine"]


class VerificationEngine:
    def __init__(self, min_high_risk_windows: int = 2, high_risk_thresh: float = 70.0):
        self.min_high_risk_windows = min_high_risk_windows
        self.high_risk_thresh = high_risk_thresh

    def evaluate(self, cand: ThreatCandidate) -> VerificationState:
        if cand.status in (VerificationState.VERIFIED_THREAT, VerificationState.REJECTED, VerificationState.BENIGN):
            return cand.status
        mr = cand.max_risk or cand.risk_scores.get("refined_risk_score", 0)
        if cand.observation_count >= self.min_high_risk_windows and mr >= self.high_risk_thresh:
            return VerificationState.THREAT_CANDIDATE
        return cand.status

    def verify(self, cand: ThreatCandidate, reason: str = "") -> None:
        cand.status = VerificationState.VERIFIED_THREAT

    def reject(self, cand: ThreatCandidate, reason: str = "") -> None:
        cand.status = VerificationState.REJECTED

    def mark_benign(self, cand: ThreatCandidate, reason: str = "") -> None:
        cand.status = VerificationState.BENIGN
