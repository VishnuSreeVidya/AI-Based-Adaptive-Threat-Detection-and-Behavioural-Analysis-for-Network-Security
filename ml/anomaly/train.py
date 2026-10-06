"""Phase 4 training for the GCAE anomaly detector.

Leakage controls enforced structurally
-------------------------------------
* The GCAE is fitted on **benign training rows only** (``BenignTraffic`` in the
  Phase 2 train split). Malicious training rows are never passed to ``fit``.
* Validation rows are used only to *monitor* loss and to *select the threshold*
  after training - never to update a gradient.
* Test rows are never loaded by the training path. ``train_gcae`` receives only
  the benign training subset, so test data cannot reach it even by accident.
* The graph index is fitted on the same benign training subset only, so
  evaluation rows never define a training node's neighbourhood.
* Phase 2 preprocessing artifacts are consumed unchanged; no scaler is fitted
  here.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch_geometric.data import Data

from ml.anomaly.graph import (
    GraphConfig,
    ReferenceGraph,
    build_evaluation_graph,
    build_training_graph,
    graph_statistics,
)
from ml.anomaly.model import ModelConfig, build_model, count_parameters, per_sample_mse
from ml.anomaly.threshold import reconstruct_and_score


@dataclass
class TrainConfig:
    """Fully explicit, reproducible training configuration."""

    kind: str = "gcae"  # "gcae" | "autoencoder"
    learning_rate: float = 1e-3
    weight_decay: float = 0.0
    epochs: int = 300
    random_seed: int = 42
    optimizer: str = "adam"
    loss: str = "mse"
    grad_clip_norm: Optional[float] = 5.0
    log_every: int = 25

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "learning_rate": self.learning_rate,
            "weight_decay": self.weight_decay,
            "epochs": self.epochs,
            "random_seed": self.random_seed,
            "optimizer": self.optimizer,
            "loss": self.loss,
            "grad_clip_norm": self.grad_clip_norm,
            "log_every": self.log_every,
        }


@dataclass
class TrainedAnomalyModel:
    model: torch.nn.Module
    model_config: ModelConfig
    train_config: TrainConfig
    graph_config: GraphConfig
    input_dim: int
    reference: Optional[ReferenceGraph] = None
    history: Dict[str, List[float]] = field(default_factory=dict)
    info: Dict[str, Any] = field(default_factory=dict)

    @property
    def device(self) -> torch.device:
        return next(self.model.parameters()).device


def set_seed(seed: int) -> None:
    """Fix every RNG that can influence Phase 4 training."""
    import random

    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(False)  # CPU GCN scatter-add is non-deterministic in order only


def _build_optimizer(model: torch.nn.Module, cfg: TrainConfig) -> torch.optim.Optimizer:
    name = cfg.optimizer.lower()
    if name == "adam":
        return torch.optim.Adam(model.parameters(), lr=cfg.learning_rate, weight_decay=cfg.weight_decay)
    if name == "adamw":
        return torch.optim.AdamW(model.parameters(), lr=cfg.learning_rate, weight_decay=cfg.weight_decay)
    if name == "sgd":
        return torch.optim.SGD(model.parameters(), lr=cfg.learning_rate, weight_decay=cfg.weight_decay)
    raise ValueError(f"unsupported optimizer: {cfg.optimizer}")


def _loss_fn(cfg: TrainConfig) -> Callable[[torch.Tensor, torch.Tensor], torch.Tensor]:
    if cfg.loss == "mse":
        return nn.functional.mse_loss
    if cfg.loss == "huber":
        return lambda a, b: nn.functional.huber_loss(a, b, delta=1.0)
    raise ValueError(f"unsupported loss: {cfg.loss}")


def train_gcae(
    benign_train_features: pd.DataFrame | np.ndarray,
    train_config: TrainConfig,
    model_config: ModelConfig,
    graph_config: GraphConfig,
    benign_val_features: Optional[pd.DataFrame | np.ndarray] = None,
    logger: Optional[Callable[[str], None]] = None,
) -> TrainedAnomalyModel:
    """Fit the anomaly autoencoder on benign training rows.

    ``benign_train_features`` must already be restricted to benign training
    rows by the caller; :func:`ml.anomaly.run_phase4.select_benign_training_rows`
    performs that restriction and is itself asserted in the tests.
    """
    log = logger or (lambda msg: None)
    set_seed(train_config.random_seed)

    X = (
        benign_train_features.to_numpy(dtype=np.float32)
        if isinstance(benign_train_features, pd.DataFrame)
        else np.asarray(benign_train_features, dtype=np.float32)
    )
    if X.ndim != 2:
        raise ValueError(f"expected 2-D feature matrix, got shape {X.shape}")
    if not np.isfinite(X).all():
        raise ValueError("training features contain NaN/Inf")
    if X.shape[1] != model_config.input_dim:
        raise ValueError(
            f"feature dim {X.shape[1]} != model_config.input_dim {model_config.input_dim}"
        )

    reference = build_reference_from_training_rows(X, graph_config)
    train_graph = build_training_graph(reference, graph_config)
    stats = graph_statistics(train_graph)
    log(
        f"training graph: nodes={stats['num_nodes']} edges={stats['num_edges']} "
        f"avg_degree={stats['avg_degree']:.2f}"
    )

    x = train_graph.x
    edge_index = train_graph.edge_index

    val_x = None
    val_edge_index = None
    if benign_val_features is not None:
        V = (
            benign_val_features.to_numpy(dtype=np.float32)
            if isinstance(benign_val_features, pd.DataFrame)
            else np.asarray(benign_val_features, dtype=np.float32)
        )
        if V.shape[1] != model_config.input_dim:
            raise ValueError("validation feature dim mismatch")
        if not np.isfinite(V).all():
            raise ValueError("validation features contain NaN/Inf")
        # Scored exactly the way test rows will be scored: attached to the
        # benign *training* reference graph, never a graph of their own.
        val_graph = build_evaluation_graph(reference, V, graph_config)
        val_x = val_graph.x
        val_edge_index = val_graph.edge_index
        val_slice = val_graph.query_slice

    model = build_model(model_config, train_config.kind)
    n_params = count_parameters(model)
    log(f"{train_config.kind}: {n_params} trainable parameters")

    optimizer = _build_optimizer(model, train_config)
    criterion = _loss_fn(train_config)

    history: Dict[str, List[float]] = {"train_loss": [], "val_loss": []}
    start = time.perf_counter()

    for epoch in range(1, train_config.epochs + 1):
        model.train()
        optimizer.zero_grad()
        reconstructed, _ = model(x, edge_index)
        loss = criterion(reconstructed, x)
        loss.backward()
        if train_config.grad_clip_norm:
            torch.nn.utils.clip_grad_norm_(model.parameters(), train_config.grad_clip_norm)
        optimizer.step()

        history["train_loss"].append(float(loss.item()))

        if val_x is not None:
            model.eval()
            with torch.no_grad():
                # Validation rows join the *training* reference graph exactly as
                # test rows will at scoring time. They never contribute a
                # gradient and are never appended to the training graph.
                rec_v, _ = model(val_x, val_edge_index)
                val_target = val_x[val_slice]
                history["val_loss"].append(float(criterion(rec_v[val_slice], val_target).item()))
        else:
            history["val_loss"].append(float("nan"))

        if epoch % train_config.log_every == 0 or epoch == 1:
            v = history["val_loss"][-1]
            log(f"epoch {epoch:4d}  train_loss={history['train_loss'][-1]:.6f}  val_loss={v:.6f}")

    elapsed = time.perf_counter() - start

    trained = TrainedAnomalyModel(
        model=model,
        model_config=model_config,
        train_config=train_config,
        graph_config=graph_config,
        input_dim=int(model_config.input_dim),
        reference=reference,
        history=history,
        info={
            "trainable_parameters": n_params,
            "training_seconds": round(elapsed, 2),
            "training_rows": int(X.shape[0]),
            "graph_statistics": stats,
            "final_train_loss": history["train_loss"][-1],
            "final_val_loss": history["val_loss"][-1],
            "minimum_train_loss": float(min(history["train_loss"])),
            "reference_graph_nodes": reference.num_nodes,
            "trained_on": "benign_training_rows_only",
        },
    )
    return trained


def build_reference_from_training_rows(
    X: np.ndarray, graph_config: GraphConfig
) -> ReferenceGraph:
    from ml.anomaly.graph import fit_reference_graph

    return fit_reference_graph(X, graph_config)
