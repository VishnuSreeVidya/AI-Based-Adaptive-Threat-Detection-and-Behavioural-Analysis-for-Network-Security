"""Graph construction for the Phase 4 GCAE.

Why a graph over network-flow samples
-------------------------------------
The source data is tabular: one row per network-flow record, one column per
feature. There is no explicit adjacency (no IP, no session id, no timestamp
column survives in the dataset). Rather than invent an arbitrary topology, the
graph is derived from the data itself:

  * **Node** = one network-flow sample.
  **Node features** = the 41 Phase 2 preprocessed flow features.
  **Edge** = Euclidean k-nearest-neighbour relation in that feature space.

Justification: flows that are behaviourally similar share statistical
signatures (packet-size distribution, flag mix, inter-arrival behaviour). A kNN
graph therefore encodes local feature-space similarity, which is exactly the
structure a GCN aggregates over. Using kNN rather than a hand-built topology
keeps the construction reproducible and free of arbitrary assumptions about
which columns represent hosts or sessions.

Design decisions (all configurable, all recorded in metadata)
------------------------------------------------------------
* ``k = 5`` neighbours (plus the node itself for the query row).
* **Undirected / symmetric**: edge (a,b) implies (b,a). Message passing in GCN
  is a symmetric neighbourhood average, so a one-directional edge would make a
  node's reconstruction depend on its index in the file, not on its features.
* **Self-loops added by GCNConv** (``add_self_loops=True``). A node must be able
  to pass its own signal; otherwise a node whose neighbours are all dissimilar
  has no path to its own features. PyG adds these automatically, so they are not
  materialised here.
* **Distance**: Euclidean on the Phase 2 standardised features. Standardisation
  already happened in Phase 2 (train-fitted StandardScaler) and is reused
  as-is, so no distance is recomputed or refitted here.

Scalability
-----------
The *training* graph contains only the benign training rows (17,133 nodes), so a
single dense graph is entirely practical - no batching or subgraph sampling is
required and **no data is silently dropped**. For evaluation we do not rebuild a
graph over the evaluation rows (that would let evaluation samples define each
other's neighbourhoods). Instead every evaluation node is attached to its kNN in
the *training* reference graph, which keeps the learned manifold fixed. This
"attach-to-reference" evaluation graph is built in chunks to bound peak memory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch
from sklearn.neighbors import NearestNeighbors
from torch_geometric.data import Data


@dataclass
class GraphConfig:
    """Configuration for kNN graph construction."""

    k: int = 5
    metric: str = "euclidean"
    directed: bool = False
    add_self_loops_in_model: bool = True
    query_chunk_size: int = 5000
    knn_algorithm: str = "brute"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "k": self.k,
            "metric": self.metric,
            "directed": self.directed,
            "add_self_loops_in_model": self.add_self_loops_in_model,
            "query_chunk_size": self.query_chunk_size,
            "knn_algorithm": self.knn_algorithm,
        }


@dataclass
class ReferenceGraph:
    """The immutable training manifold that evaluation nodes attach to."""

    features: np.ndarray  # (n_ref, d) float32
    knn: NearestNeighbors
    config: GraphConfig
    node_ids: np.ndarray = field(default_factory=lambda: np.empty(0, dtype=np.int64))

    @property
    def num_nodes(self) -> int:
        return int(self.features.shape[0])

    @property
    def feature_dim(self) -> int:
        return int(self.features.shape[1])


def fit_reference_graph(
    reference_features: pd.DataFrame | np.ndarray,
    config: GraphConfig,
) -> ReferenceGraph:
    """Fit the kNN index over the reference (benign training) nodes only.

    This is the only place a neighbour index is fitted. Evaluation and test rows
    are *queried* against it, never fitted into it, so no evaluation information
    can influence the learned topology.
    """
    X = (
        reference_features.to_numpy(dtype=np.float32)
        if isinstance(reference_features, pd.DataFrame)
        else np.asarray(reference_features, dtype=np.float32)
    )
    if not np.isfinite(X).all():
        raise ValueError("reference features contain NaN/Inf")
    if X.shape[0] < config.k + 1:
        raise ValueError(f"reference set too small for k={config.k}: {X.shape[0]} rows")

    knn = NearestNeighbors(
        n_neighbors=config.k + 1,
        algorithm=config.knn_algorithm,
        metric=config.metric,
        n_jobs=-1,
    ).fit(X)
    return ReferenceGraph(features=X, knn=knn, config=config, node_ids=np.arange(X.shape[0]))


def build_training_graph(
    reference: ReferenceGraph,
    config: Optional[GraphConfig] = None,
) -> Data:
    """Build the undirected symmetric kNN graph over the reference nodes.

    Self-loops are excluded here (each node is trivially its own nearest
    neighbour) and added inside the model by ``GCNConv``.
    """
    cfg = config or reference.config
    X = reference.features
    n = X.shape[0]

    # n+1 neighbours requested, drop the first (distance 0 = self).
    _, idx = reference.knn.kneighbors(X, return_distance=True)
    neighbours = idx[:, 1 : cfg.k + 1].astype(np.int64)

    src = np.repeat(np.arange(n, dtype=np.int64), cfg.k)
    dst = neighbours.reshape(-1)
    edge_index = np.stack([src, dst], axis=0)

    if not cfg.directed:
        edge_index = np.concatenate([edge_index, edge_index[::-1]], axis=1)

    # Drop any self-loop: a node's own row is trivially its own nearest
    # neighbour, and GCNConv adds self-loops itself.
    keep = edge_index[0] != edge_index[1]
    edge_index = edge_index[:, keep]

    # De-duplicate while keeping deterministic order.
    key = edge_index[0].astype(np.int64) * n + edge_index[1].astype(np.int64)
    _, uniq = np.unique(key, return_index=True)
    uniq.sort()
    edge_index = edge_index[:, uniq]

    x = torch.from_numpy(X)
    ei = torch.from_numpy(edge_index)
    return Data(x=x, edge_index=ei, num_nodes=n)


def build_evaluation_graph(
    reference: ReferenceGraph,
    query_features: pd.DataFrame | np.ndarray,
    config: Optional[GraphConfig] = None,
) -> Data:
    """Attach query nodes to their kNN **inside the training reference graph**.

    The returned graph contains ``reference.num_nodes + n_query`` nodes: the
    reference (benign training) rows first, then the query rows. This is required
    because a GCN edge index must address the node tensor it aggregates over, so
    the reference features must actually be present.

    Query rows receive messages from their k reference neighbours and are never
    neighbours of one another, so evaluation-set structure cannot leak backwards
    into the model. Queries are processed in chunks to bound peak memory.

    The caller reads query-node outputs via ``data.query_slice``.
    """
    cfg = config or reference.config
    Q = (
        query_features.to_numpy(dtype=np.float32)
        if isinstance(query_features, pd.DataFrame)
        else np.asarray(query_features, dtype=np.float32)
    )
    if not np.isfinite(Q).all():
        raise ValueError("query features contain NaN/Inf")
    if Q.shape[1] != reference.feature_dim:
        raise ValueError(
            f"query feature dim {Q.shape[1]} != reference dim {reference.feature_dim}"
        )

    n_q = Q.shape[0]
    n_r = reference.num_nodes

    neighbour_blocks: List[np.ndarray] = []
    for start in range(0, n_q, cfg.query_chunk_size):
        block = Q[start : start + cfg.query_chunk_size]
        _, idx = reference.knn.kneighbors(block, return_distance=True)
        neighbour_blocks.append(idx[:, : cfg.k].astype(np.int64))

    neighbours = np.vstack(neighbour_blocks)  # (n_q, k) indices into the reference

    q_ids = n_r + np.arange(n_q, dtype=np.int64)
    src = np.repeat(q_ids, cfg.k)  # messages flow reference -> query
    dst = neighbours.reshape(-1)

    self_loop = np.stack([q_ids, q_ids], axis=0)
    edge_index = np.concatenate([np.stack([src, dst], axis=0), self_loop], axis=1)

    key = edge_index[0].astype(np.int64) * (n_r + n_q) + edge_index[1].astype(np.int64)
    _, uniq = np.unique(key, return_index=True)
    uniq.sort()
    edge_index = edge_index[:, uniq]

    x = torch.from_numpy(np.vstack([reference.features, Q]))
    ei = torch.from_numpy(edge_index)
    data = Data(x=x, edge_index=ei, num_nodes=n_r + n_q)
    data.query_slice = slice(n_r, n_r + n_q)
    data.reference_slice = slice(0, n_r)
    return data


def graph_statistics(data: Data) -> Dict[str, Any]:
    """Structural summary used for reporting and metadata."""
    n = int(data.num_nodes)
    ei = data.edge_index
    m = int(ei.shape[1])
    self_loops = int((ei[0] == ei[1]).sum())
    degrees = np.zeros(n, dtype=np.int64)
    if m:
        np.add.at(degrees, ei[0], 1)
    return {
        "num_nodes": n,
        "num_edges": m,
        "self_loops": self_loops,
        "avg_degree": float(degrees.mean()) if n else 0.0,
        "min_degree": int(degrees.min()) if n else 0,
        "max_degree": int(degrees.max()) if n else 0,
        "feature_dim": int(data.x.shape[1]),
        "density": float(m / (n * (n - 1))) if n > 1 else 0.0,
    }
