from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Union

import numpy as np

from ml.behaviour.validation import validate_features, BEHAVIOUR_NUMERIC_FIELDS
from ml.behaviour.serialization import save_json, load_json

__all__ = ["BehaviourBaseline", "create_baseline_from_normal", "DEFAULT_BASELINE_PATH"]


DEFAULT_BASELINE_PATH = Path("data/models/behaviour_baseline.json")


def _stats(arr: np.ndarray) -> Dict[str, float]:
    if len(arr) == 0:
        return {
            "count": 0.0,
            "mean": 0.0,
            "std": 0.0,
            "min": 0.0,
            "max": 0.0,
            "median": 0.0,
        }
    return {
        "count": float(len(arr)),
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr, ddof=0)),
        "min": float(np.min(arr)),
        "max": float(np.max(arr)),
        "median": float(np.median(arr)),
    }


class BehaviourBaseline:
    def __init__(
        self,
        baseline: Dict[str, Any],
        baseline_id: str | None = None,
        created_at: float | None = None,
        generator: str | None = None,
        sample_count: int | None = None,
        seed: int | None = None,
    ):
        self.baseline = baseline
        self.baseline_id = baseline_id or f"baseline_{int(time.time())}"
        self.created_at = created_at or time.time()
        # Optional provenance metadata. Old baseline files without these
        # fields still load; the attributes are then None.
        self.generator = generator
        self.sample_count = sample_count
        self.seed = seed

    @staticmethod
    def from_observations(
        observations: List[Dict[str, Any]],
        baseline_id: str | None = None,
        metadata: Dict[str, Any] | None = None,
    ) -> "BehaviourBaseline":
        if not observations:
            raise ValueError("no observations to build baseline")
        merged: Dict[str, List[float]] = {k: [] for k in BEHAVIOUR_NUMERIC_FIELDS}
        for obs in observations:
            vf = validate_features(obs)
            for k in BEHAVIOUR_NUMERIC_FIELDS:
                if k in vf:
                    merged[k].append(vf[k])
        base: Dict[str, Any] = {}
        for k in BEHAVIOUR_NUMERIC_FIELDS:
            base[k] = _stats(np.array(merged[k], dtype=float))
        meta = dict(metadata or {})
        return BehaviourBaseline(
            {"features": base},
            baseline_id=baseline_id,
            generator=meta.get("generator"),
            sample_count=meta.get("sample_count"),
            seed=meta.get("seed"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "baseline_id": self.baseline_id,
            "created_at": self.created_at,
            "baseline": self.baseline,
        }
        metadata: Dict[str, Any] = {}
        if self.generator is not None:
            metadata["generator"] = self.generator
        if self.sample_count is not None:
            metadata["sample_count"] = self.sample_count
        if self.seed is not None:
            metadata["seed"] = self.seed
        if metadata:
            out["metadata"] = metadata
        return out

    def save(self, path: Union[str, Path] = DEFAULT_BASELINE_PATH) -> Path:
        return save_json(self.to_dict(), path)

    @classmethod
    def load(cls, path: Union[str, Path] = DEFAULT_BASELINE_PATH) -> "BehaviourBaseline":
        d = load_json(path)
        meta = d.get("metadata") if isinstance(d.get("metadata"), dict) else {}
        return cls(
            d["baseline"],
            baseline_id=d.get("baseline_id"),
            created_at=d.get("created_at"),
            generator=meta.get("generator"),
            sample_count=meta.get("sample_count"),
            seed=meta.get("seed"),
        )


def create_baseline_from_normal(
    observations: List[Dict[str, Any]],
    baseline_id: str | None = None,
    metadata: Dict[str, Any] | None = None,
) -> BehaviourBaseline:
    return BehaviourBaseline.from_observations(
        observations, baseline_id=baseline_id, metadata=metadata
    )
