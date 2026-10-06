"""GCAE and non-graph autoencoder baseline models for Phase 4.

The GCAE encoder/decoder are GCN layers over the kNN graph from
``ml.anomaly.graph``. The baseline is a plain MLP autoencoder on the identical
41 features, so the only difference between the two experiments is whether
graph structure is available.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GCNConv


@dataclass
class ModelConfig:
    """Configurable GCAE / AE architecture.

    ``input_dim`` is never assumed - it is read from the Phase 2 artifacts at
    runtime and recorded here.
    """

    input_dim: int
    hidden_dim: int = 64
    latent_dim: int = 16
    num_gcn_layers_encoder: int = 2
    num_gcn_layers_decoder: int = 2
    dropout: float = 0.0
    activation: str = "relu"
    add_self_loops: bool = True
    normalize: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_dim": self.input_dim,
            "hidden_dim": self.hidden_dim,
            "latent_dim": self.latent_dim,
            "num_gcn_layers_encoder": self.num_gcn_layers_encoder,
            "num_gcn_layers_decoder": self.num_gcn_layers_decoder,
            "dropout": self.dropout,
            "activation": self.activation,
            "add_self_loops": self.add_self_loops,
            "normalize": self.normalize,
        }


def _activation(name: str) -> nn.Module:
    if name == "relu":
        return nn.ReLU()
    if name == "elu":
        return nn.ELU()
    if name == "tanh":
        return nn.Tanh()
    raise ValueError(f"unsupported activation: {name}")


class GCNStack(nn.Module):
    """Sequence of GCNConv / activation / dropout layers.

    ``nn.Sequential`` cannot be used because every GCNConv needs the
    ``edge_index`` argument threaded through the stack.
    """

    def __init__(
        self,
        in_dim: int,
        out_dim: int,
        hidden_dim: int,
        n_layers: int,
        dropout: float,
        activation: str,
        add_self_loops: bool,
        normalize: bool,
    ) -> None:
        super().__init__()
        layers: list[nn.Module] = []
        current = in_dim
        n_body = max(1, n_layers - 1)
        for _ in range(n_body):
            layers.append(
                GCNConv(
                    current,
                    hidden_dim,
                    add_self_loops=add_self_loops,
                    normalize=normalize,
                )
            )
            layers.append(_activation(activation))
            if dropout > 0:
                layers.append(nn.Dropout(dropout))
            current = hidden_dim
        layers.append(
            GCNConv(
                current,
                out_dim,
                add_self_loops=add_self_loops,
                normalize=normalize,
            )
        )
        self.layers = nn.ModuleList(layers)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        for layer in self.layers:
            if isinstance(layer, GCNConv):
                x = layer(x, edge_index)
            else:
                x = layer(x)
        return x


class GCAE(nn.Module):
    """Graph Convolutional Autoencoder.

    Encoder: GCNConv(input->hidden) -> act -> GCNConv(hidden->latent)
    Decoder: GCNConv(latent->hidden) -> act -> GCNConv(hidden->input)

    Depth is configurable per side. Decoder weights are not tied to the encoder:
    an autoencoder decoder must be able to reconstruct inputs, and weight tying
    across graph convolutions is not generally valid.
    """

    def __init__(self, config: ModelConfig) -> None:
        super().__init__()
        self.config = config
        common = dict(
            hidden_dim=config.hidden_dim,
            dropout=config.dropout,
            activation=config.activation,
            add_self_loops=config.add_self_loops,
            normalize=config.normalize,
        )
        self.encoder = GCNStack(
            in_dim=config.input_dim,
            out_dim=config.latent_dim,
            n_layers=config.num_gcn_layers_encoder,
            **common,
        )
        self.decoder = GCNStack(
            in_dim=config.latent_dim,
            out_dim=config.input_dim,
            n_layers=config.num_gcn_layers_decoder,
            **common,
        )

    def encode(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        return self.encoder(x, edge_index)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor):
        latent = self.encode(x, edge_index)
        reconstructed = self.decoder(latent, edge_index)
        return reconstructed, latent


class AutoencoderBaseline(nn.Module):
    """Non-graph MLP autoencoder baseline on the same features."""

    def __init__(self, config: ModelConfig) -> None:
        super().__init__()
        self.config = config
        self.encoder = nn.Sequential(
            nn.Linear(config.input_dim, config.hidden_dim),
            nn.ReLU(),
            nn.Linear(config.hidden_dim, config.latent_dim),
        )
        self.decoder = nn.Sequential(
            nn.Linear(config.latent_dim, config.hidden_dim),
            nn.ReLU(),
            nn.Linear(config.hidden_dim, config.input_dim),
        )

    def encode(self, x: torch.Tensor, edge_index: Optional[torch.Tensor] = None) -> torch.Tensor:
        return self.encoder(x)

    def forward(self, x: torch.Tensor, edge_index: Optional[torch.Tensor] = None):
        latent = self.encoder(x)
        reconstructed = self.decoder(latent)
        return reconstructed, latent


def per_sample_mse(
    original: torch.Tensor, reconstructed: torch.Tensor, eps: float = 1e-12
) -> torch.Tensor:
    """Per-sample mean squared reconstruction error.

    Numerically stable: the ``clamp_min`` keeps the gradient finite if a
    reconstruction is numerically identical to the input.
    """
    diff = original - reconstructed
    per_element = diff.pow(2)
    return per_element.mean(dim=1).clamp_min(eps)


def build_model(config: ModelConfig, kind: str) -> nn.Module:
    if kind == "gcae":
        return GCAE(config)
    if kind == "autoencoder":
        return AutoencoderBaseline(config)
    raise ValueError(f"unknown model kind: {kind}")


def count_parameters(model: nn.Module) -> int:
    return int(sum(p.numel() for p in model.parameters() if p.requires_grad))
