from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List

from ml.behaviour.serialization import save_json
from ml.threat_intelligence.models import VerificationState

__all__ = ["DatasetUpdate"]


DEFAULT_EXT = Path("data/processed/verified_threat_candidates/extension.json")


class DatasetUpdate:
    def __init__(self, ext_path: Path | str = DEFAULT_EXT):
        self.ext_path = Path(ext_path)
        self.records: List[Dict[str, Any]] = []
        self.version = 1

    def queue_verified(self, cand: Dict[str, Any]) -> None:
        if cand.get("status") != VerificationState.VERIFIED_THREAT.value:
            return
        rec = {
            "sample_id": f"v{int(time.time()*1000)}",
            "source": cand.get("source", "synthetic"),
            "verified_label": "VERIFIED_THREAT",
            "verification_status": "VERIFIED_THREAT",
            "timestamp": time.time(),
            "feature_vector": cand.get("features", {}),
            "provenance": {"candidate_id": cand.get("candidate_id")},
        }
        self.records.append(rec)

    def save_extension(self, version: int | None = None) -> Path:
        v = version or self.version
        data = {
            "dataset_extension_version": v,
            "creation_timestamp": time.time(),
            "num_records": len(self.records),
            "records": self.records,
        }
        p = self.ext_path.parent / f"extension_v{v}.json"
        return save_json(data, p)
