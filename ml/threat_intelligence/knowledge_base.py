from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ml.behaviour.serialization import save_json, load_json
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.models import VerificationState

__all__ = ["ThreatKnowledgeBase"]


DEFAULT_TKB_PATH = Path("data/processed/threat_knowledge_base.json")


class ThreatKnowledgeBase:
    def __init__(self, path: Path | str = DEFAULT_TKB_PATH):
        self.path = Path(path)
        self.candidates: Dict[str, ThreatCandidate] = {}
        self.verified: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            try:
                data = load_json(self.path)
                self.verified = data.get("verified", [])
            except Exception:
                self.verified = []

    def save(self) -> Path:
        data = {
            "version": "1.0",
            "updated_at": time.time(),
            "verified": self.verified,
            "candidates": {k: v.to_dict() for k, v in self.candidates.items()},
        }
        return save_json(data, self.path)

    def add_candidate(self, cand: ThreatCandidate) -> ThreatCandidate:
        if cand.candidate_id in self.candidates:
            return self.candidates[cand.candidate_id]
        self.candidates[cand.candidate_id] = cand
        return cand

    def get_candidate(self, cid: str) -> ThreatCandidate | None:
        return self.candidates.get(cid)

    def add_verified(self, cand: ThreatCandidate) -> None:
        if cand.status != VerificationState.VERIFIED_THREAT:
            raise ValueError("candidate not verified")
        rec = cand.to_dict()
        rec["added_at"] = time.time()
        self.verified.append(rec)
