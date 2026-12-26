"""Evaluation helpers for the held-out attack-class experiment (Phase 15).

Scope
-----
Binary evaluation of **benign vs held-out attack** outcomes plus a chunked
nearest-neighbour distance helper for near-duplicate screening.

These helpers are deliberately INDEPENDENT of training, threshold selection and
model inference: they consume boolean flags (already decided by whichever
detector the experiment is scoring), class labels, and feature arrays.

Metric space & terminology
--------------------------
Rows are partitioned into two outcome classes for evaluation:

* *attack*   - rows whose original label is in the held-out class set,
* *benign*   - rows whose original label is the benign class.

The flag (prediction) is a boolean per row. The confusion matrix uses
``labels=("benign", "attack")`` with rows = actual, columns = predicted:

    [[TN, FP],
     [FN, TP]]

Definitions (binary positive class = attack):

* detection rate / attack recall : ``TP / (TP + FN)``
* benign false-positive rate      : ``FP / (FP + TN)``
* benign specificity              : ``TN / (TN + FP)``
* precision                       : ``TP / (TP + FP)``

Zero-denominator convention: a rate whose denominator is 0 is **None**, never
0.0 - returning 0.0 could be misread as "0% detection" when in fact no such rows
exist. Aggregated metrics recompute from summed counts, so empty per-class
slices remain representable.

Nearest-neighbour helper
------------------------
``nearest_neighbour_distances`` measures each query row (typically held-out test
rows) against a reference set (typically permitted, non-held-out training rows)
with the Euclidean metric in the **feature space of the supplied arrays**. The
caller is responsible for passing features in a consistent, comparable scale
(the Phase 2 train-fitted scaler transform, i.e. the same model-space used for
classification) - distances across different scales are meaningless.

``near_duplicate_summary`` counts rows whose distance is below a threshold. The
threshold is a REPORTING SCREEN ONLY: ``distance < threshold`` indicates rows
that are (near-)identical in the scaled feature space. It does *not* prove the
absence of leakage - near-duplicates above the threshold may still exist, and
leakage also concerns statistics fitted on held-out rows, not just exact copies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
from sklearn.neighbors import NearestNeighbors

BENIGN_CLASS_NAME = "BenignTraffic"
CONFUSION_LABELS: Tuple[str, str] = ("benign", "attack")
#: Reporting screen only - see module docstring. Rows whose scaled-feature
#: distance to the nearest permitted training row is below this are flagged as
#: candidate near-duplicates. The choice is arbitrary; it never "proves" that
#: leakage is absent.
DEFAULT_NEAR_DUPLICATE_THRESHOLD: float = 1e-6

_QUANTILE_LEVELS: Tuple[float, ...] = (0.0, 0.25, 0.5, 0.75, 0.95, 1.0)


# --------------------------------------------------------------------------- #
# binary outcomes
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class OutcomeCounts:
    """Raw counts for one binary evaluation slice."""

    n_benign: int
    n_attack: int
    flagged_benign: int  # false positives (benign rows flagged)
    flagged_attack: int  # true positives (attack rows flagged)

    @property
    def tn(self) -> int:
        return self.n_benign - self.flagged_benign

    @property
    def fp(self) -> int:
        return self.flagged_benign

    @property
    def fn(self) -> int:
        return self.n_attack - self.flagged_attack

    @property
    def tp(self) -> int:
        return self.flagged_attack

    @property
    def total(self) -> int:
        return self.n_benign + self.n_attack

    def confusion_matrix(self) -> Dict[str, Any]:
        return {
            "labels": list(CONFUSION_LABELS),
            "matrix": [[self.tn, self.fp], [self.fn, self.tp]],
            "true_negative": self.tn,
            "false_positive": self.fp,
            "false_negative": self.fn,
            "true_positive": self.tp,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_benign": self.n_benign,
            "n_attack": self.n_attack,
            "flagged_benign": self.flagged_benign,
            "flagged_attack": self.flagged_attack,
        }


@dataclass(frozen=True)
class Metrics:
    """Binary metrics from one outcome slice.

    ``None`` (never 0.0) marks a rate whose denominator is 0.
    """

    counts: OutcomeCounts
    detection_rate: Optional[float]  # attack recall
    benign_false_positive_rate: Optional[float]
    benign_specificity: Optional[float]
    precision: Optional[float]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "counts": self.counts.to_dict(),
            "confusion_matrix": self.counts.confusion_matrix(),
            "detection_rate": self.detection_rate,
            "benign_false_positive_rate": self.benign_false_positive_rate,
            "benign_specificity": self.benign_specificity,
            "precision": self.precision,
        }


def _as_bool(a: Sequence[bool]) -> np.ndarray:
    return np.asarray(a, dtype=bool)


def metrics_from_counts(counts: OutcomeCounts) -> Metrics:
    tp, fp, fn, tn = counts.tp, counts.fp, counts.fn, counts.tn

    def _rate(num: int, den: int) -> Optional[float]:
        return float(num / den) if den > 0 else None

    return Metrics(
        counts=counts,
        detection_rate=_rate(tp, tp + fn),
        benign_false_positive_rate=_rate(fp, fp + tn),
        benign_specificity=_rate(tn, tn + fp),
        precision=_rate(tp, tp + fp),
    )


def evaluate_binary(is_attack: Sequence[bool], flag: Sequence[bool]) -> Metrics:
    """Binary metrics where ``is_attack`` selects the positive class rows.

    ``flag`` is the boolean detector decision per row. Lengths must match.
    Empty input is allowed and yields zero counts with ``None`` rates.
    """
    is_attack = _as_bool(is_attack)
    flag = _as_bool(flag)
    if is_attack.shape != flag.shape:
        raise ValueError(
            f"is_attack and flag must have the same length: "
            f"{is_attack.shape} vs {flag.shape}"
        )

    flagged_attack = int((is_attack & flag).sum())
    flagged_benign = int((~is_attack & flag).sum())
    counts = OutcomeCounts(
        n_benign=int((~is_attack).sum()),
        n_attack=int(is_attack.sum()),
        flagged_benign=flagged_benign,
        flagged_attack=flagged_attack,
    )
    return metrics_from_counts(counts)


# --------------------------------------------------------------------------- #
# per-class / aggregated held-out evaluation
# --------------------------------------------------------------------------- #


@dataclass
class HeldoutEvaluation:
    """Aggregate (all held-out classes vs benign) plus per-held-out-class metrics."""

    aggregate: Metrics
    per_class: Dict[str, Metrics]
    n_rows: int
    n_benign_rows: int
    n_heldout_rows: int
    n_excluded_rows: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_rows": self.n_rows,
            "n_benign_rows": self.n_benign_rows,
            "n_heldout_rows": self.n_heldout_rows,
            "n_excluded_rows": self.n_excluded_rows,
            "aggregate": self.aggregate.to_dict(),
            "per_class": {k: v.to_dict() for k, v in sorted(self.per_class.items())},
        }


def evaluate_heldout(
    labels: Sequence[str],
    flag: Sequence[bool],
    heldout_classes: Iterable[str],
    benign_class_name: str = BENIGN_CLASS_NAME,
) -> HeldoutEvaluation:
    """Evaluate benign-vs-held-out-attack decisions on one slice of rows.

    Rows whose label is neither benign nor in ``heldout_classes`` (i.e. the
    permitted known attacks that remain in the experiment control set) are
    excluded from every count and reported in ``n_excluded_rows``.

    Per-class metrics re-use the same benign rows as the negative class, so the
    per-class benign false-positive rate equals the aggregate benign FPR.
    """
    labels = np.asarray(list(labels), dtype=object)
    flag = _as_bool(flag)
    if labels.shape != flag.shape:
        raise ValueError(f"labels and flag must have the same length: {labels.shape} vs {flag.shape}")

    heldout = set(heldout_classes)
    if benign_class_name in heldout:
        raise ValueError(
            f"benign class {benign_class_name!r} must not be listed in heldout_classes"
        )

    benign_mask = labels == benign_class_name
    heldout_mask = np.isin(labels, np.array(sorted(heldout), dtype=object))
    excluded_mask = ~(benign_mask | heldout_mask)

    # Restrict the aggregate to benign + held-out rows only so excluded rows
    # (permitted known attacks) never count as benign negatives.
    aggregate_slice = benign_mask | heldout_mask
    aggregate = evaluate_binary(heldout_mask[aggregate_slice], flag[aggregate_slice])

    present_labels = sorted({str(l) for l in labels[heldout_mask].tolist()})
    per_class: Dict[str, Metrics] = {}
    for cls in present_labels:
        row_mask = benign_mask | (labels == cls)
        per_class[cls] = evaluate_binary(labels[row_mask] == cls, flag[row_mask])

    return HeldoutEvaluation(
        aggregate=aggregate,
        per_class=per_class,
        n_rows=int(len(labels)),
        n_benign_rows=int(benign_mask.sum()),
        n_heldout_rows=int(heldout_mask.sum()),
        n_excluded_rows=int(excluded_mask.sum()),
    )


# --------------------------------------------------------------------------- #
# chunked nearest-neighbour distances (near-duplicate screening)
# --------------------------------------------------------------------------- #


def nearest_neighbour_distances(
    queries: np.ndarray,
    reference: np.ndarray,
    k: int = 1,
    metric: str = "euclidean",
    chunk_size: int = 20000,
) -> Tuple[np.ndarray, np.ndarray]:
    """Distance of each query row to its ``k`` nearest reference rows.

    Parameters
    ----------
    queries : (n_queries, d) float array - typically held-out test rows.
    reference : (n_reference, d) float array - typically permitted training rows.
        Both must live in the same feature space and scale (the caller applies
        any scaling), otherwise distances are meaningless.
    k : number of neighbours per query (1 by default).
    metric : sklearn distance metric; ``euclidean`` is the document default.
    chunk_size : queries are processed in chunks so memory stays bounded
        (the kNN index is built on ``reference`` once).

    Returns ``(distances, indices)`` with shape ``(n_queries, k)`` each.
    Deterministic for deterministic metrics (e.g. euclidean).
    """
    queries = np.asarray(queries, dtype=np.float64)
    reference = np.asarray(reference, dtype=np.float64)

    if queries.ndim != 2 or reference.ndim != 2:
        raise ValueError("queries and reference must be 2-D arrays")
    if queries.shape[1] != reference.shape[1]:
        raise ValueError(
            f"feature dimension mismatch: queries={queries.shape[1]} "
            f"reference={reference.shape[1]}"
        )
    if k < 1:
        raise ValueError(f"k must be >= 1, got {k}")
    if reference.shape[0] == 0:
        raise ValueError("reference must contain at least one row")
    if k > reference.shape[0]:
        raise ValueError(f"k={k} exceeds reference rows={reference.shape[0]}")

    if queries.shape[0] == 0:
        return np.empty((0, k), dtype=np.float64), np.empty((0, k), dtype=np.int64)

    nn = NearestNeighbors(n_neighbors=k, metric=metric)
    nn.fit(reference)

    dist_parts: List[np.ndarray] = []
    idx_parts: List[np.ndarray] = []
    for start in range(0, queries.shape[0], chunk_size):
        end = min(start + chunk_size, queries.shape[0])
        d, i = nn.kneighbors(queries[start:end])
        dist_parts.append(d)
        idx_parts.append(i)

    return np.concatenate(dist_parts, axis=0), np.concatenate(idx_parts, axis=0)


def near_duplicate_summary(
    distances: np.ndarray,
    threshold: float = DEFAULT_NEAR_DUPLICATE_THRESHOLD,
    neighbour_index: int = 0,
    note: str = "reporting screen only, not a proof of leakage absence",
) -> Dict[str, Any]:
    """Summarise nearest-neighbour distances as a near-duplicate screen.

    ``distances`` may be the full ``(n, k)`` array from
    ``nearest_neighbour_distances``; ``neighbour_index`` selects which neighbour
    to inspect (0 = nearest). The threshold is a reporting heuristic: rows below
    it are candidate near-duplicates in the scaled feature space. It does NOT
    prove the absence of leakage (see module docstring / ``note``).
    """
    distances = np.asarray(distances, dtype=np.float64)
    if distances.ndim == 1:
        distances = distances.reshape(-1, 1)
    if distances.ndim != 2:
        raise ValueError("distances must be 1-D or 2-D")
    if neighbour_index >= distances.shape[1]:
        raise ValueError(
            f"neighbour_index={neighbour_index} out of range for {distances.shape[1]} neighbours"
        )

    d = distances[:, neighbour_index]
    n = int(len(d))
    n_below = int((d < threshold).sum())

    if n == 0:
        quantiles: Dict[str, Optional[float]] = {str(l): None for l in _QUANTILE_LEVELS}
    else:
        quantiles = {str(l): float(v) for l, v in zip(_QUANTILE_LEVELS, np.quantile(d, _QUANTILE_LEVELS))}

    return {
        "metric": "euclidean",
        "feature_space": "the scaled (model-space) feature arrays supplied by the caller",
        "neighbour_index": int(neighbour_index),
        "n_rows": n,
        "threshold": float(threshold),
        "n_below_threshold": n_below,
        "share_below_threshold": float(n_below / n) if n else 0.0,
        "distance_quantiles": quantiles,
        "note": note,
    }