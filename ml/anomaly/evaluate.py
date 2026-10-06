"""Evaluation for Phase 4 anomaly detection.

Ground truth convention
-----------------------
Labels are used **only here**, for scoring. The anomaly task is framed as:

    positive class  = MALICIOUS / anomalous  (i.e. "deviates from benign")
    negative class  = BENIGN

An alert therefore means "this flow does not look like the learned benign
pattern". It does **not** mean "confirmed malicious" and it does **not** mean
"confirmed zero-day". The dataset contains only known attack classes, so a
correct anomaly flag on a known attack class shows that the deviation-based
signal works - it does not demonstrate novel-attack discovery.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
)

from ml.classification.utils import BENIGN, BINARY_CLASS_ORDER, MALICIOUS

#: Ordered confusion-matrix labels: [BENIGN, MALICIOUS].
CM_LABELS = list(BINARY_CLASS_ORDER)


def evaluate_anomaly_detection(
    y_true_binary: np.ndarray,
    anomaly_flag: np.ndarray,
    reconstruction_error: Optional[np.ndarray] = None,
    split_name: str = "test",
) -> Dict[str, Any]:
    """Full anomaly-detection metric bundle for one split.

    ``anomaly_flag=True`` predicts MALICIOUS.
    """
    y_true = np.asarray(y_true_binary, dtype=object)
    flag = np.asarray(anomaly_flag, dtype=bool)
    if y_true.shape[0] != flag.shape[0]:
        raise ValueError("y_true and anomaly_flag length mismatch")

    # Map truth to the same positive convention used for the flag.
    truth_positive = y_true == MALICIOUS
    pred_positive = flag

    cm = confusion_matrix(truth_positive, pred_positive, labels=[False, True])
    tn, fp, fn, tp = cm.ravel()

    precision, recall, f1, support = precision_recall_fscore_support(
        truth_positive, pred_positive, labels=[True], zero_division=0
    )

    per_class = {
        BENIGN: {
            "precision": float(precision_score(truth_positive, pred_positive, pos_label=False, zero_division=0)),
            "recall": float(recall_score(truth_positive, pred_positive, pos_label=False, zero_division=0)),
            "f1": float(f1_score(truth_positive, pred_positive, pos_label=False, zero_division=0)),
            "support": int((~truth_positive).sum()),
        },
        MALICIOUS: {
            "precision": float(precision[0]),
            "recall": float(recall[0]),
            "f1": float(f1[0]),
            "support": int(support[0]),
        },
    }

    out: Dict[str, Any] = {
        "split": split_name,
        "evaluated_rows": int(y_true.shape[0]),
        "pos_class_convention": "positive = anomalous (deviates from benign)",
        "accuracy": float(accuracy_score(truth_positive, pred_positive)),
        "precision": float(precision[0]),
        "recall": float(recall[0]),
        "f1": float(f1[0]),
        "macro_f1": float(f1_score(truth_positive, pred_positive, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(truth_positive, pred_positive, average="weighted", zero_division=0)),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": ["BENIGN", "MALICIOUS"],
            "matrix": cm.astype(int).tolist(),
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "false_positive_count": int(fp),
        "false_negative_count": int(fn),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
        "anomaly_detection_rate": float(flag.mean()),
        "benign_count": int((~truth_positive).sum()),
        "malicious_count": int(truth_positive.sum()),
        "flagged_count": int(flag.sum()),
        "interpretation_warning": (
            "Ground truth here is the known 34-class label collapsed to benign/attack. "
            "A true positive means a KNOWN attack deviated from benign behaviour. "
            "This is NOT evidence of zero-day or novel-attack detection."
        ),
    }

    if reconstruction_error is not None:
        benign_err = np.asarray(reconstruction_error, dtype=np.float64)[~truth_positive]
        mal_err = np.asarray(reconstruction_error, dtype=np.float64)[truth_positive]
        if benign_err.size and mal_err.size:
            pooled = np.sqrt(
                ((benign_err.size - 1) * benign_err.var(ddof=1) + (mal_err.size - 1) * mal_err.var(ddof=1))
                / (benign_err.size + mal_err.size - 2)
            )
            out["separation"] = {
                "mean_error_benign": float(benign_err.mean()),
                "mean_error_malicious": float(mal_err.mean()),
                "median_error_benign": float(np.median(benign_err)),
                "median_error_malicious": float(np.median(mal_err)),
                "cohens_d": float((mal_err.mean() - benign_err.mean()) / pooled)
                if pooled > 0
                else 0.0,
                "auc": float(_auc(benign_err, mal_err)),
            }
    return out


def _auc(negative_scores: np.ndarray, positive_scores: np.ndarray) -> float:
    """AUC via rank statistic (no sklearn dependency, ties handled by average rank)."""
    scores = np.concatenate([negative_scores, positive_scores])
    labels = np.concatenate([np.zeros(len(negative_scores)), np.ones(len(positive_scores))])
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=np.float64)
    sorted_scores = scores[order]

    i = 0
    while i < len(sorted_scores):
        j = i
        while j + 1 < len(sorted_scores) and sorted_scores[j + 1] == sorted_scores[i]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        ranks[order[i : j + 1]] = avg_rank
        i = j + 1

    n_pos = float(labels.sum())
    n_neg = float(len(labels) - n_pos)
    if n_pos == 0 or n_neg == 0:
        return 0.0
    rank_sum = ranks[labels == 1].sum()
    return float((rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def per_attack_analysis(
    original_labels: np.ndarray,
    anomaly_flag: np.ndarray,
    reconstruction_error: Optional[np.ndarray] = None,
    split_name: str = "test",
) -> Dict[str, Any]:
    """Anomaly rate and error statistics grouped by original 34-class label.

    All original labels are preserved; none are merged or dropped.
    """
    labels = np.asarray(original_labels, dtype=object)
    flag = np.asarray(anomaly_flag, dtype=bool)
    err = (
        np.asarray(reconstruction_error, dtype=np.float64)
        if reconstruction_error is not None
        else None
    )

    rows: List[Dict[str, Any]] = []
    for label in sorted(set(labels.tolist())):
        mask = labels == label
        n = int(mask.sum())
        flagged = int(flag[mask].sum())
        row: Dict[str, Any] = {
            "original_label": str(label),
            "is_benign_class": str(label) == "BenignTraffic",
            "samples": n,
            "flagged_anomalous": flagged,
            "not_flagged": n - flagged,
            "anomaly_rate": (flagged / n) if n else 0.0,
        }
        if err is not None:
            e = err[mask]
            row["mean_reconstruction_error"] = float(e.mean())
            row["median_reconstruction_error"] = float(np.median(e))
            row["p95_reconstruction_error"] = float(np.percentile(e, 95))
        rows.append(row)

    return {
        "split": split_name,
        "note": (
            "Grouping of anomaly-detector output by the original 34-class label. "
            "Labels are preserved exactly; no merging or deletion."
        ),
        "per_original_label": rows,
    }


def score_separation_report(
    split_name: str,
    y_true_binary: np.ndarray,
    reconstruction_error: np.ndarray,
) -> Dict[str, Any]:
    """Separability of the raw error, independent of any threshold."""
    y_true = np.asarray(y_true_binary, dtype=object)
    err = np.asarray(reconstruction_error, dtype=np.float64)
    benign = err[y_true == BENIGN]
    mal = err[y_true == MALICIOUS]
    return {
        "split": split_name,
        "benign_mean_error": float(benign.mean()) if benign.size else 0.0,
        "malicious_mean_error": float(mal.mean()) if mal.size else 0.0,
        "auc": _auc(benign, mal) if benign.size and mal.size else 0.0,
    }
