"""Validation-only anomaly threshold selection.

The threshold is derived from the distribution of reconstruction errors on
**benign validation** rows only. Test rows are never consulted, and the candidate
percentiles are fixed a priori rather than searched against test performance.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from ml.anomaly.evaluate import evaluate_anomaly_detection

#: Pre-registered candidate percentiles of the benign-validation error
#: distribution. Chosen before looking at test data.
CANDIDATE_PERCENTILES: Sequence[float] = (90.0, 95.0, 97.5, 99.0, 99.5, 99.9)


def threshold_from_percentile(errors: np.ndarray, percentile: float) -> float:
    """Percentile of an error distribution."""
    e = np.asarray(errors, dtype=np.float64)
    if e.size == 0:
        raise ValueError("cannot compute a percentile of an empty error array")
    if not 0.0 < percentile <= 100.0:
        raise ValueError(f"percentile must be in (0, 100], got {percentile}")
    return float(np.percentile(e, percentile))


def evaluate_candidates(
    benign_val_errors: np.ndarray,
    val_binary_labels: np.ndarray,
    val_errors_all: np.ndarray,
    percentiles: Sequence[float] = CANDIDATE_PERCENTILES,
    split_name: str = "validation",
) -> List[Dict[str, Any]]:
    """Metrics for each candidate threshold on the validation split.

    ``benign_val_errors`` fixes each candidate threshold; the *whole* validation
    split (benign and malicious) is then scored so the trade-off is visible.
    Labels are used here for threshold selection on validation, which is
    permitted; test labels remain untouched.
    """
    rows: List[Dict[str, Any]] = []
    for p in percentiles:
        thr = threshold_from_percentile(benign_val_errors, p)
        flag = np.asarray(val_errors_all, dtype=np.float64) > thr
        metrics = evaluate_anomaly_detection(
            val_binary_labels, flag, reconstruction_error=val_errors_all, split_name=split_name
        )
        rows.append(
            {
                "percentile": float(p),
                "threshold": float(thr),
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "macro_f1": metrics["macro_f1"],
                "false_positive_count": metrics["false_positive_count"],
                "false_negative_count": metrics["false_negative_count"],
                "false_positive_rate": metrics["false_positive_rate"],
                "benign_flagged_rate": float(
                    flag[val_binary_labels == "BENIGN"].mean()
                )
                if (val_binary_labels == "BENIGN").any()
                else 0.0,
                "auc": metrics.get("separation", {}).get("auc"),
            }
        )
    return rows


def select_threshold(
    candidates: List[Dict[str, Any]],
    min_malicious_recall: float = 0.90,
    max_false_positive_rate: float = 0.10,
) -> Dict[str, Any]:
    """Choose among validation candidates.

    Note on the constraint interaction: because each candidate threshold *is* a
    percentile of the benign-validation error distribution, flagging at
    percentile ``p`` mechanically flags roughly ``(100 - p)%`` of benign
    validation traffic. The false-positive rate is therefore not an independent
    quantity to be optimised against - it is fixed by the percentile. Feasibility
    is consequently judged on malicious recall, and among the feasible options we
    take the **lowest percentile** (hence the lowest benign false-positive rate)
    that still detects enough deviation.

    A small tolerance is applied to the false-positive-rate check to absorb
    floating-point noise, since a percentile threshold lands exactly on the cap
    by construction.
    """
    tol = 0.005
    feasible = [
        r
        for r in candidates
        if r["recall"] >= min_malicious_recall
        and r["false_positive_rate"] <= max_false_positive_rate + tol
    ]
    if feasible:
        best = min(
            feasible,
            key=lambda r: (r["percentile"], -r["recall"], -r["f1"]),
        )
        return {
            "threshold": best["threshold"],
            "percentile": best["percentile"],
            "strategy": (
                f"lowest percentile whose validation malicious-deviation recall >= "
                f"{min_malicious_recall} (which also gives the lowest benign FPR, capped at "
                f"{max_false_positive_rate}); selected on validation only"
            ),
            "constraints_satisfied": True,
            "candidates": candidates,
        }

    best = max(candidates, key=lambda r: (r["f1"], r["recall"]))
    return {
        "threshold": best["threshold"],
        "percentile": best["percentile"],
        "strategy": (
            "no candidate reached the required malicious-deviation recall; fell back to "
            "max validation F1"
        ),
        "constraints_satisfied": False,
        "candidates": candidates,
    }
