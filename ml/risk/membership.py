from __future__ import annotations

from typing import Callable, Dict, Tuple

import numpy as np

__all__ = ["MFS", "RISK_MF", "PROB_MF", "ANOM_MF", "fuzzify_prob", "fuzzify_anom"]


def _tri(a: float, b: float, c: float) -> Callable[[np.ndarray], np.ndarray]:
    def f(x: np.ndarray) -> np.ndarray:
        y = np.zeros_like(x, dtype=float)
        mask1 = (x >= a) & (x < b)
        y[mask1] = (x[mask1] - a) / (b - a) if (b - a) > 1e-18 else 0.0
        mask2 = (x >= b) & (x <= c)
        y[mask2] = (c - x[mask2]) / (c - b) if (c - b) > 1e-18 else 0.0
        return y
    return f


def _trap(a: float, b: float, c: float, d: float) -> Callable[[np.ndarray], np.ndarray]:
    def f(x: np.ndarray) -> np.ndarray:
        y = np.zeros_like(x, dtype=float)
        mask1 = (x >= a) & (x < b)
        y[mask1] = (x[mask1] - a) / (b - a) if (b - a) > 1e-18 else 0.0
        mask2 = (x >= b) & (x <= c)
        y[mask2] = 1.0
        mask3 = (x > c) & (x <= d)
        y[mask3] = (d - x[mask3]) / (d - c) if (d - c) > 1e-18 else 0.0
        return y
    return f


MFS = {
    "prob": ("LOW", "MEDIUM", "HIGH"),
    "anom": ("LOW", "MEDIUM", "HIGH"),
    "risk": ("LOW", "MEDIUM", "HIGH"),
}


PROB_MF: Dict[str, Callable[[np.ndarray], np.ndarray]] = {
    "LOW": _trap(0.0, 0.0, 0.3, 0.4),
    "MEDIUM": _tri(0.3, 0.5, 0.7),
    "HIGH": _trap(0.6, 0.7, 1.0, 1.0),
}

ANOM_MF: Dict[str, Callable[[np.ndarray], np.ndarray]] = {
    "LOW": _trap(0.0, 0.0, 0.25, 0.35),
    "MEDIUM": _tri(0.25, 0.45, 0.65),
    "HIGH": _trap(0.55, 0.7, 1.0, 1.0),
}

RISK_MF: Dict[str, Callable[[np.ndarray], np.ndarray]] = {
    "LOW": _trap(0.0, 0.0, 20.0, 40.0),
    "MEDIUM": _tri(30.0, 50.0, 70.0),
    "HIGH": _trap(60.0, 80.0, 100.0, 100.0),
}


def fuzzify_prob(p: float) -> Dict[str, float]:
    x = np.array([p], dtype=float)
    return {
        "LOW": float(PROB_MF["LOW"](x)[0]),
        "MEDIUM": float(PROB_MF["MEDIUM"](x)[0]),
        "HIGH": float(PROB_MF["HIGH"](x)[0]),
    }


def fuzzify_anom(a: float) -> Dict[str, float]:
    x = np.array([a], dtype=float)
    return {
        "LOW": float(ANOM_MF["LOW"](x)[0]),
        "MEDIUM": float(ANOM_MF["MEDIUM"](x)[0]),
        "HIGH": float(ANOM_MF["HIGH"](x)[0]),
    }
