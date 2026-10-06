from __future__ import annotations

from typing import Dict, Tuple

__all__ = ["RULES", "RULE_LIST", "evaluate_rules"]


RULE_LIST: Tuple[Tuple[str, str, str], ...] = (
    ("LOW", "LOW", "LOW"),
    ("LOW", "MEDIUM", "MEDIUM"),
    ("LOW", "HIGH", "HIGH"),
    ("MEDIUM", "LOW", "MEDIUM"),
    ("MEDIUM", "MEDIUM", "MEDIUM"),
    ("MEDIUM", "HIGH", "HIGH"),
    ("HIGH", "LOW", "HIGH"),
    ("HIGH", "MEDIUM", "HIGH"),
    ("HIGH", "HIGH", "HIGH"),
)


def evaluate_rules(
    mu_p: Dict[str, float], mu_a: Dict[str, float]
) -> Dict[str, float]:
    f_low = 0.0
    f_med = 0.0
    f_high = 0.0
    for p_t, a_t, r_t in RULE_LIST:
        w = min(mu_p.get(p_t, 0.0), mu_a.get(a_t, 0.0))
        if r_t == "LOW":
            if w > f_low:
                f_low = w
        elif r_t == "MEDIUM":
            if w > f_med:
                f_med = w
        elif r_t == "HIGH":
            if w > f_high:
                f_high = w
    return {"LOW": f_low, "MEDIUM": f_med, "HIGH": f_high}


RULES = RULE_LIST
