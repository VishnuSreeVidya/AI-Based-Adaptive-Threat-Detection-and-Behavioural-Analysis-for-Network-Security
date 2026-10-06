from __future__ import annotations

import math
from typing import Any, Union

import numpy as np

__all__ = ["validate_prob", "validate_anomaly_score"]


def _is_finite_scalar(x: Any) -> bool:
    try:
        if isinstance(x, (bool,)):
            return False
        if isinstance(x, (float, int)):
            pass
        elif isinstance(x, (np.integer, np.floating)):
            pass
        else:
            return False
        fx = float(x)
    except Exception:
        return False
    if math.isnan(fx) or math.isinf(fx):
        return False
    return True


def validate_prob(p: Union[float, int, np.number]) -> float:
    if not _is_finite_scalar(p):
        raise ValueError("probability is not finite")
    fp = float(p)
    if fp < 0.0 or fp > 1.0:
        raise ValueError(f"probability must be in [0, 1], got {fp}")
    return fp


def validate_anomaly_score(a: Union[float, int, np.number]) -> float:
    if not _is_finite_scalar(a):
        raise ValueError("anomaly_score is not finite")
    fa = float(a)
    if fa < 0.0 or fa > 1.0:
        raise ValueError(f"anomaly_score must be in [0, 1], got {fa}")
    return fa
