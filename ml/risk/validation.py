from __future__ import annotations

import math
from typing import Any, Union

import numpy as np

__all__ = ["validate_prob", "validate_anomaly_score", "validate_prob_or_val", "validate_anom_or_val", "validate_nonneg", "validate_range"]


def _is_finite_scalar(x: Any) -> bool:
    if isinstance(x, bool):
        return False
    if isinstance(x, (float, int)):
        pass
    elif isinstance(x, (np.integer, np.floating)):
        pass
    else:
        return False
    fx = float(x)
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


def validate_prob_or_val(p: Any) -> float:
    return validate_prob(p)


def validate_anom_or_val(a: Any) -> float:
    return validate_anomaly_score(a)


def validate_nonneg(x: Any, name: str = "value") -> float:
    if not _is_finite_scalar(x):
        raise ValueError(f"{name} is not finite")
    fx = float(x)
    if fx < 0.0:
        raise ValueError(f"{name} must be >= 0")
    return fx


def validate_range(x: Any, lo: float, hi: float, name: str = "value") -> float:
    if not _is_finite_scalar(x):
        raise ValueError(f"{name} is not finite")
    fx = float(x)
    if fx < lo or fx > hi:
        raise ValueError(f"{name} must be in [{lo}, {hi}]")
    return fx
