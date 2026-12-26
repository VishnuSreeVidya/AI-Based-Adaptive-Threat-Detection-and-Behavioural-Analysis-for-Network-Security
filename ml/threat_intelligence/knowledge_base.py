from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

from ml.behaviour.serialization import load_json
from ml.threat_intelligence.candidate import (
    HUMAN_REVIEWED_STATUSES,
    ThreatCandidate,
)
from ml.threat_intelligence.models import VerificationState

logger = logging.getLogger(__name__)

__all__ = ["ThreatKnowledgeBase"]


DEFAULT_TKB_PATH = Path("data/processed/threat_knowledge_base.json")


def _atomic_save_json(data: Dict[str, Any], target: Path) -> Path:
    """Write JSON atomically via a same-directory temporary file and os.replace."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
        tmp_name = None
    except Exception:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    return target


class ThreatKnowledgeBase:
    def __init__(self, path: Path | str | None = None):
        # Resolve the default at call time so tests can redirect
        # ``DEFAULT_TKB_PATH`` without changing production behaviour.
        self.path = Path(DEFAULT_TKB_PATH if path is None else path)
        self.candidates: Dict[str, ThreatCandidate] = {}
        self.verified: List[Dict[str, Any]] = []
        self.review_audit: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = load_json(self.path)
        except Exception:
            logger.warning(
                "failed to load threat knowledge base from %s",
                self.path,
                exc_info=True,
            )
            self.verified = []
            self.candidates = {}
            self.review_audit = []
            return

        if not isinstance(data, dict):
            logger.warning("threat knowledge base at %s is not a JSON object; ignoring", self.path)
            self.verified = []
            self.candidates = {}
            self.review_audit = []
            return

        verified = data.get("verified", [])
        self.verified = list(verified) if isinstance(verified, list) else []

        raw_audit = data.get("review_audit", [])
        self.review_audit = (
            [rec for rec in raw_audit if isinstance(rec, dict)]
            if isinstance(raw_audit, list)
            else []
        )

        raw_candidates = data.get("candidates", {})
        loaded: Dict[str, ThreatCandidate] = {}
        if isinstance(raw_candidates, dict):
            items = raw_candidates.items()
        elif isinstance(raw_candidates, list):
            # Defensive compatibility: accept list-shaped candidates.
            items = []
            for rec in raw_candidates:
                if isinstance(rec, dict):
                    cid = str(rec.get("candidate_id") or "").strip()
                    if cid:
                        items.append((cid, rec))
        else:
            items = []

        for key, rec in items:
            if not isinstance(rec, dict):
                logger.warning("skipping malformed threat candidate %r (not an object)", key)
                continue
            try:
                cand = ThreatCandidate.from_dict(rec)
            except Exception:
                logger.warning(
                    "skipping malformed threat candidate %r in %s",
                    key,
                    self.path,
                    exc_info=True,
                )
                continue
            # Prefer the embedded candidate_id; keep key as fallback only.
            loaded[cand.candidate_id] = cand
        self.candidates = loaded

    def save(self) -> Path:
        data = {
            "version": "1.0",
            "updated_at": time.time(),
            "verified": self.verified,
            "review_audit": [dict(rec) for rec in self.review_audit if isinstance(rec, dict)],
            "candidates": {k: v.to_dict() for k, v in self.candidates.items()},
        }
        return _atomic_save_json(data, self.path)

    def add_candidate(self, cand: ThreatCandidate) -> ThreatCandidate:
        """Add a candidate, or merge a duplicate observation by candidate_id.

        Existing human-reviewed statuses are never overwritten by automatic
        observation/status updates.
        """
        existing = self.candidates.get(cand.candidate_id)
        if existing is None:
            self.candidates[cand.candidate_id] = cand
            return cand
        if existing is cand:
            # Preserve legacy no-op behavior for the exact same object.
            return existing

        # Duplicate observation: update counters/evidence/risk safely.
        risk = getattr(cand, "max_risk", 0.0)
        if isinstance(getattr(cand, "risk_scores", None), dict):
            rr = cand.risk_scores.get("refined_risk_score")
            if rr is not None:
                try:
                    risk = float(rr)
                except (TypeError, ValueError):
                    risk = getattr(cand, "max_risk", 0.0)
        existing.update_observation(evidence=getattr(cand, "evidence", None), risk=risk)

        # Merge safe summary fields (do not assume raw payloads are present).
        if isinstance(cand.risk_scores, dict) and cand.risk_scores:
            existing.risk_scores.update(cand.risk_scores)
        if isinstance(cand.behaviour_scores, dict) and cand.behaviour_scores:
            existing.behaviour_scores.update(cand.behaviour_scores)
        if isinstance(cand.features, dict) and cand.features:
            existing.features.update(cand.features)
        if cand.monitoring_window and not existing.monitoring_window:
            existing.monitoring_window = cand.monitoring_window
        # Keep the earliest first_seen; update_observation already refreshed last_seen.
        if cand.first_seen is not None and existing.first_seen is not None:
            existing.first_seen = min(existing.first_seen, cand.first_seen)

        # Never overwrite human-reviewed statuses with ANOMALY/automatic updates.
        if existing.status not in HUMAN_REVIEWED_STATUSES:
            if cand.status in HUMAN_REVIEWED_STATUSES:
                existing.status = cand.status
            elif cand.status != VerificationState.ANOMALY:
                existing.status = cand.status

        return existing

    def get_candidate(self, cid: str) -> ThreatCandidate | None:
        return self.candidates.get(cid)

    def add_verified(self, cand: ThreatCandidate) -> None:
        if cand.status != VerificationState.VERIFIED_THREAT:
            raise ValueError("candidate not verified")
        # Defense-in-depth: do not append duplicate verified entries for the same candidate.
        if any(isinstance(rec, dict) and rec.get("candidate_id") == cand.candidate_id for rec in self.verified):
            return
        rec = cand.to_dict()
        rec["added_at"] = time.time()
        self.verified.append(rec)
