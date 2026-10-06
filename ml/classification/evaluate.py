"""Evaluation helpers and validation-only threshold analysis for Phase 3.

Nothing in this module ever selects a threshold using test data. The test
split is only touched by ``evaluate_split`` when explicitly called by the
final-evaluation step in ``run_phase3.py``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
)

from ml.classification.utils import BENIGN, BINARY_CLASS_ORDER, MALICIOUS


def probability_index(model: Any, X: pd.DataFrame) -> int:
    """Index of the MALICIOUS probability column in ``model.classes_``."""
    classes = list(model.classes_)
    if MALICIOUS not in classes:
        raise ValueError(f"model.classes_ does not contain {MALICIOUS}: {classes}")
    return classes.index(MALICIOUS)


def positive_probabilities(model: Any, X: pd.DataFrame) -> np.ndarray:
    """P(MALICIOUS) for each row, taken from the trained model."""
    proba = model.predict_proba(X)
    return proba[:, probability_index(model, X)]


def predict_from_threshold(malicious_proba: np.ndarray, threshold: float) -> np.ndarray:
    """Apply the decision threshold. MALICIOUS when p >= threshold."""
    return np.where(np.asarray(malicious_proba, dtype=float) >= float(threshold), MALICIOUS, BENIGN)


def compute_metrics(
    y_true: Sequence[str],
    y_pred: Sequence[str],
    threshold: float,
    split_name: str,
) -> Dict[str, Any]:
    """Full metric bundle for one split at one threshold."""
    y_true = np.asarray(y_true, dtype=object)
    y_pred = np.asarray(y_pred, dtype=object)

    labels = list(BINARY_CLASS_ORDER)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    tn, fp, fn, tp = cm.ravel()

    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    per_class = {
        cls: {
            "precision": float(precision[i]),
            "recall": float(recall[i]),
            "f1": float(f1[i]),
            "support": int(support[i]),
        }
        for i, cls in enumerate(labels)
    }

    total = int(cm.sum())
    report = classification_report(y_true, y_pred, labels=labels, zero_division=0, output_dict=True)

    return {
        "split": split_name,
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, pos_label=MALICIOUS, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, pos_label=MALICIOUS, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, pos_label=MALICIOUS, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": labels,
            "matrix": cm.astype(int).tolist(),
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "false_positive_count": int(fp),
        "false_negative_count": int(fn),
        "actual_positive_count": int(fn + tp),
        "actual_negative_count": int(tn + fp),
        "classification_report": report,
        "evaluated_rows": total,
    }


def threshold_sweep(
    y_true: Sequence[str],
    malicious_proba: Sequence[float],
    thresholds: Sequence[float],
) -> List[Dict[str, Any]]:
    """Metrics across candidate thresholds on the given (validation) split."""
    y_true = np.asarray(y_true, dtype=object)
    proba = np.asarray(malicious_proba, dtype=float)
    rows: List[Dict[str, Any]] = []
    for t in thresholds:
        pred = predict_from_threshold(proba, t)
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, pred, labels=[MALICIOUS], zero_division=0
        )
        benign_p, benign_r, benign_f1, _ = precision_recall_fscore_support(
            y_true, pred, labels=[BENIGN], zero_division=0
        )
        cm = confusion_matrix(y_true, pred, labels=list(BINARY_CLASS_ORDER))
        tn, fp, fn, tp = cm.ravel()
        rows.append(
            {
                "threshold": float(t),
                "accuracy": float(accuracy_score(y_true, pred)),
                "malicious_precision": float(precision[0]),
                "malicious_recall": float(recall[0]),
                "malicious_f1": float(f1[0]),
                "benign_precision": float(benign_p[0]),
                "benign_recall": float(benign_r[0]),
                "benign_f1": float(benign_f1[0]),
                "macro_f1": float(f1_score(y_true, pred, average="macro", zero_division=0)),
                "weighted_f1": float(f1_score(y_true, pred, average="weighted", zero_division=0)),
                "false_positives": int(fp),
                "false_negatives": int(fn),
                "true_positives": int(tp),
                "true_negatives": int(tn),
                "fn_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
                "fp_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
            }
        )
    return rows


def select_threshold(
    sweep: List[Dict[str, Any]],
    min_malicious_recall: float = 0.99,
    min_benign_precision: float = 0.90,
    baseline: float = 0.5,
) -> Dict[str, Any]:
    """Pick a threshold from a *validation* sweep only.

    Security rationale: a missed attack (false negative) is generally far more
    costly than a false alarm, so among thresholds that keep benign precision
    acceptable we prefer the one maximising malicious recall, then F1. If no
    threshold satisfies the guards we fall back to the one maximising F1.
    """
    feasible = [
        r
        for r in sweep
        if r["malicious_recall"] >= min_malicious_recall and r["benign_precision"] >= min_benign_precision
    ]
    if feasible:
        best = max(feasible, key=lambda r: (r["malicious_recall"], r["malicious_f1"], -r["false_positives"]))
        return {
            "threshold": best["threshold"],
            "strategy": (
                f"maximise malicious recall subject to recall>={min_malicious_recall} and "
                f"benign precision>={min_benign_precision}"
            ),
            "constraints_satisfied": True,
            "metrics_at_threshold": best,
        }

    best = max(sweep, key=lambda r: (r["malicious_f1"], r["malicious_recall"]))
    return {
        "threshold": best["threshold"],
        "strategy": "no threshold met the recall/precision guards; fell back to max malicious F1",
        "constraints_satisfied": False,
        "metrics_at_threshold": best,
    }


def per_attack_breakdown(
    y_true_original: Sequence[str],
    y_pred: Sequence[str],
    split_name: str,
) -> Dict[str, Any]:
    """Resolve MALICIOUS predictions back to the original 34-class labels.

    This is analysis only - it is NOT a 34-class classifier. It reports, per
    original attack label, how often the binary stage flagged it as MALICIOUS.
    """
    orig = np.asarray(y_true_original, dtype=object)
    pred = np.asarray(y_pred, dtype=object)
    flagged = pred == MALICIOUS

    rows = []
    for label in sorted(set(orig.tolist())):
        mask = orig == label
        n = int(mask.sum())
        detected = int((mask & flagged).sum())
        rows.append(
            {
                "original_label": str(label),
                "is_benign_class": str(label) == "BenignTraffic",
                "samples": n,
                "flagged_malicious": detected,
                "missed_as_benign": n - detected,
                "detection_rate": (detected / n) if n else 0.0,
            }
        )
    return {
        "split": split_name,
        "note": (
            "Analysis of binary-stage decisions against original labels. "
            "Not a 34-class classifier; no attack-type model was trained."
        ),
        "per_original_label": rows,
    }
