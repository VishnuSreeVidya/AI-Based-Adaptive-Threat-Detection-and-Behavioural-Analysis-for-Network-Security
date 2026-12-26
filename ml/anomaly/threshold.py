"""Reconstruction-error scoring and anomaly-score normalisation.

Terminology used throughout Phase 4
-----------------------------------
An **anomaly** is a flow whose reconstruction error is high relative to the
distribution of errors on *learned benign behaviour*. An anomaly is **not**
asserted to be malicious and is **not** asserted to be a zero-day attack. Only
the Phase 3 classifier makes claims about known attack classes; unknown-attack
attribution is out of scope for this phase.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

import numpy as np
import pandas as pd
import torch

from ml.anomaly.model import per_sample_mse


def reconstruct_components(
    model: torch.nn.Module,
    x: torch.Tensor,
    edge_index: torch.Tensor,
    batch_size: Optional[int] = None,
    node_slice: Optional[slice] = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return ``(reconstruction_error, latent, reconstructed)`` for selected nodes.

    Runs one forward pass under ``no_grad`` in eval mode. ``reconstructed``
    contains the decoded feature rows for the same nodes as the errors, so
    callers can attribute the error to individual features without a second
    forward pass. ``node_slice`` restricts returned rows to the query nodes.
    """
    model.eval()
    with torch.no_grad():
        if batch_size is None:
            reconstructed, latent = model(x, edge_index)
            errors = per_sample_mse(x, reconstructed).cpu().numpy()
            latent = latent.cpu().numpy()
            rec_np = reconstructed.cpu().numpy()
        else:
            errors = np.empty(x.shape[0], dtype=np.float64)
            latents = []
            recs = []
            for start in range(0, x.shape[0], batch_size):
                xb = x[start : start + batch_size]
                rec_b, lat_b = model(xb, None)
                errors[start : start + batch_size] = per_sample_mse(xb, rec_b).cpu().numpy()
                latents.append(lat_b.cpu().numpy())
                recs.append(rec_b.cpu().numpy())
            latent = np.vstack(latents)
            rec_np = np.vstack(recs)

    if node_slice is not None:
        errors = errors[node_slice]
        latent = latent[node_slice]
        rec_np = rec_np[node_slice]
    return errors, latent, rec_np


def reconstruct_and_score(
    model: torch.nn.Module,
    x: torch.Tensor,
    edge_index: torch.Tensor,
    batch_size: Optional[int] = None,
    node_slice: Optional[slice] = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Return ``(reconstruction_error, latent)`` for the selected nodes.

    Inference runs under ``no_grad`` in eval mode.

    ``node_slice`` restricts the returned rows, which is what evaluation graphs
    need: they physically contain the benign reference nodes plus the query
    nodes, and only the query rows must be reported.

    ``batch_size`` is honoured by the non-graph baseline to bound activation
    memory. Graph models require the full edge index, so they are always scored
    whole-graph.
    """
    errors, latent, _ = reconstruct_components(
        model, x, edge_index, batch_size=batch_size, node_slice=node_slice
    )
    return errors, latent


@dataclass
class AnomalyNormalizer:
    """Maps raw reconstruction error onto an interpretable [0, 1] score.

    The raw MSE is unbounded and its scale depends on feature dimensionality and
    the units of the (standardised) inputs, so it cannot be compared across
    models or datasets. We therefore report a *monotonic* rescaling:

        anomaly_score = clip( (error - lo) / (hi - lo), 0, 1 )

    where ``lo``/``hi`` are robust quantiles (default 1st/99th percentile) of the
    reconstruction errors on the **benign training** set. This is a linear
    stretch of the raw error: it changes no ranking, so threshold behaviour is
    identical to using the raw error, and the endpoints mean "about as normal
as / as deviant as the benign 1st/99th percentile".

    Quantiles rather than min/max: the benign training error distribution is
    extremely heavy-tailed (a handful of nodes reach ~1e3 MSE while the median
    is ~0.18), so a min-max stretch would compress almost every real sample into
    [0, 0.001] and carry no information. Values beyond the quantiles saturate at
    0 or 1 by design; the *raw* error is always retained alongside the score,
    because the stretched value carries no absolute meaning.

    ``percentile_score`` (empirical CDF over the same training errors) is the
    statistically meaningful companion, and is what the threshold logic uses.
    """

    lo: float
    hi: float
    lo_quantile: float = 0.01
    hi_quantile: float = 0.99

    def to_dict(self) -> Dict[str, float]:
        return {
            "lo": float(self.lo),
            "hi": float(self.hi),
            "lo_quantile": float(self.lo_quantile),
            "hi_quantile": float(self.hi_quantile),
            "basis": "quantiles of benign training reconstruction errors",
        }

    @classmethod
    def from_errors(
        cls,
        errors: np.ndarray,
        lo_quantile: float = 0.01,
        hi_quantile: float = 0.99,
    ) -> "AnomalyNormalizer":
        e = np.asarray(errors, dtype=np.float64)
        return cls(
            lo=float(np.quantile(e, lo_quantile)),
            hi=float(np.quantile(e, hi_quantile)),
            lo_quantile=float(lo_quantile),
            hi_quantile=float(hi_quantile),
        )

    def normalize(self, errors: np.ndarray) -> np.ndarray:
        e = np.asarray(errors, dtype=np.float64)
        span = self.hi - self.lo
        if span <= 0:
            return np.zeros_like(e)
        return np.clip((e - self.lo) / span, 0.0, 1.0)


def empirical_percentile_scores(
    reference_errors: np.ndarray, errors: np.ndarray
) -> np.ndarray:
    """Fraction of *reference* (benign training) errors each error exceeds.

    Returns values in [0, 1]. A score of 0.95 means this sample's error is higher
    than 95% of the benign training errors. Computed from the training error
    distribution only - no validation or test statistic is involved.
    """
    ref = np.sort(np.asarray(reference_errors, dtype=np.float64))
    e = np.asarray(errors, dtype=np.float64)
    return np.searchsorted(ref, e, side="right") / max(len(ref), 1)


def build_score_frame(
    sample_ids: np.ndarray,
    errors: np.ndarray,
    normalizer: AnomalyNormalizer,
    reference_errors: np.ndarray,
    threshold: Optional[float] = None,
) -> pd.DataFrame:
    """Assemble the per-sample output table.

    Columns: sample_id, reconstruction_error, anomaly_score,
    percentile_score, anomaly_flag (if a threshold is supplied).
    """
    errors = np.asarray(errors, dtype=np.float64)
    scores = normalizer.normalize(errors)
    pct = empirical_percentile_scores(reference_errors, errors)

    out = pd.DataFrame(
        {
            "sample_id": np.asarray(sample_ids, dtype=np.int64),
            "reconstruction_error": errors,
            "anomaly_score": scores,
            "percentile_score": pct,
        }
    )
    if threshold is not None:
        out["anomaly_flag"] = out["reconstruction_error"] > float(threshold)
    out.attrs["interpretation"] = (
        "anomaly_score is a linear min-max stretch of reconstruction_error over the benign "
        "training error range; it is monotone, so ranking is identical to the raw error. "
        "percentile_score is the empirical CDF of benign training errors. "
        "A flag means 'deviates from learned benign behaviour', not 'confirmed attack'."
    )
    return out


def error_statistics(errors: np.ndarray) -> Dict[str, float]:
    """Aggregate reconstruction-error statistics (raw, not normalised)."""
    e = np.asarray(errors, dtype=np.float64)
    if e.size == 0:
        return {}
    return {
        "count": int(e.size),
        "mean": float(np.mean(e)),
        "std": float(np.std(e)),
        "min": float(np.min(e)),
        "p25": float(np.percentile(e, 25)),
        "median": float(np.median(e)),
        "p75": float(np.percentile(e, 75)),
        "p90": float(np.percentile(e, 90)),
        "p95": float(np.percentile(e, 95)),
        "p99": float(np.percentile(e, 99)),
        "max": float(np.max(e)),
        "skew": float(_skew(e)),
    }


def _skew(x: np.ndarray) -> float:
    n = x.size
    if n < 3:
        return 0.0
    m = x.mean()
    s = x.std()
    if s == 0:
        return 0.0
    return float(np.mean(((x - m) / s) ** 3))
