from __future__ import annotations

import json
import math
import pickle
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

__all__ = [
    "FeatureAdapterError",
    "FeatureContract",
    "AdaptedFeatures",
    "adapt_window",
    "transform_feature_dict",
]

CONTRACT_METADATA_PATH = Path("data/processed/preprocessing_metadata.json")
SCALER_PATH = Path("data/processed/scaler.pkl")
TRAIN_SPLIT_PATH = Path("data/processed/X_train.parquet")
TRAIN_LABELS_PATH = Path("data/processed/y_train.parquet")
BENIGN_LABEL = "BenignTraffic"
EXPECTED_FEATURE_COUNT = 41

# Features that controlled telemetry cannot observe directly. They are filled
# with a controlled default (see NOT_OBSERVABLE default policy below) and are
# always reported in the availability accounting as controlled defaults.
NOT_OBSERVABLE_FEATURES: Tuple[str, ...] = (
    "Header_Length",
    "Drate",
    "rst_flag_number",
    "psh_flag_number",
    "ack_flag_number",
    "ack_count",
    "syn_count",
    "fin_count",
    "urg_count",
    "rst_count",
    "Number",
    "Magnitue",
    "Radius",
    "Covariance",
    "Variance",
    "Weight",
)

DEFAULT_POLICY_BENIGN = "benign_class_train_median"
DEFAULT_POLICY_CONTRACT = "train_median_impute_contract"

# Controlled-telemetry protocol -> IANA numeric code used by the dataset's
# "Protocol Type" column (empirically dominant codes: 6.0 TCP, 17.0 UDP, 1.0 ICMP).
PROTOCOL_IANA: Dict[str, float] = {
    "TCP": 6.0,
    "HTTP": 6.0,
    "HTTPS": 6.0,
    "SSH": 6.0,
    "UDP": 17.0,
    "DNS": 17.0,
    "DHCP": 17.0,
    "ICMP": 1.0,
}

TRANSPORT_TCP = {"TCP", "HTTP", "HTTPS", "SSH"}
TRANSPORT_UDP = {"UDP", "DNS", "DHCP"}
IP_PROTOCOLS = {"TCP", "HTTP", "HTTPS", "SSH", "UDP", "DNS", "DHCP", "ICMP"}

# IAT in the dataset follows the CICFlowMeter convention: nanoseconds
# (verified: train median 83,123,889.8 ns ~ 83 ms).
IAT_NANOSECONDS = 1e9


class FeatureAdapterError(ValueError):
    """Raised when a monitoring window cannot be mapped to the feature contract."""


@dataclass(frozen=True)
class FeatureContract:
    """Authoritative 41-feature contract, loaded from the Phase 2 artifacts.

    Feature names/order come from ``preprocessing_metadata.json`` (single
    source of truth, shared by preprocessing, classification and anomaly
    phases).

    Controlled defaults for features that controlled telemetry cannot observe
    are the *benign-class* medians of the Phase 2 training split when that
    split is available (``benign_class_train_median``), falling back to the
    contract's overall train medians from ``impute_values``
    (``train_median_impute_contract``) when it is not.

    Why not the overall train median by default: the training split is ~97.5%
    attack traffic, so its medians score as malicious on their own - an
    all-median feature vector reaches malicious_probability 0.92 and forces
    every monitoring window to BLOCK, which would make window-to-window
    comparison meaningless. A feature we cannot observe must not by itself be
    evidence of an attack, so unknowns default to the benign-class median.
    """

    feature_names: Tuple[str, ...]
    controlled_defaults: Dict[str, float]
    scaler: Any
    default_policy: str = DEFAULT_POLICY_CONTRACT

    @staticmethod
    def load(
        metadata_path: Path = CONTRACT_METADATA_PATH,
        scaler_path: Path = SCALER_PATH,
        train_split_path: Path = TRAIN_SPLIT_PATH,
        train_labels_path: Path = TRAIN_LABELS_PATH,
    ) -> "FeatureContract":
        if not metadata_path.exists():
            raise FeatureAdapterError(
                f"feature contract unavailable: {metadata_path} not found "
                "(regenerate via the Phase 2 preprocessing pipeline)"
            )
        if not scaler_path.exists():
            raise FeatureAdapterError(
                f"scaler unavailable: {scaler_path} not found "
                "(regenerate via the Phase 2 preprocessing pipeline)"
            )
        meta = json.loads(metadata_path.read_text(encoding="utf-8"))
        names = tuple(meta.get("feature_names", ()))
        if len(names) != EXPECTED_FEATURE_COUNT:
            raise FeatureAdapterError(
                f"feature contract has {len(names)} features, expected {EXPECTED_FEATURE_COUNT}"
            )
        contract_defaults = {k: float(meta["impute_values"][k]) for k in names}
        with open(scaler_path, "rb") as fh:
            scaler = pickle.load(fh)
        if getattr(scaler, "n_features_in_", None) != EXPECTED_FEATURE_COUNT:
            raise FeatureAdapterError("scaler does not match the 41-feature contract")

        # Controlled defaults always cover all 41 features: the contract's
        # train medians, with the not-directly-observable subset replaced by
        # benign-class medians when the Phase 2 split is available.
        defaults = dict(contract_defaults)
        policy = DEFAULT_POLICY_CONTRACT
        benign, benign_policy = _benign_class_defaults(
            names, scaler, train_split_path, train_labels_path
        )
        if benign is not None:
            defaults.update(benign)
            policy = benign_policy
        return FeatureContract(
            feature_names=names,
            controlled_defaults=defaults,
            scaler=scaler,
            default_policy=policy,
        )


def _benign_class_defaults(
    names: Tuple[str, ...],
    scaler: Any,
    train_split_path: Path,
    train_labels_path: Path,
) -> Tuple[Dict[str, float] | None, str]:
    """Median of the benign training rows, mapped back to raw units.

    Returns ``(None, reason)`` when the split is unavailable so the caller can
    fall back to the Phase 2 contract medians (the Phase 14 tests skip in that
    case, like the other artifact-dependent tests).
    """
    if not train_split_path.exists() or not train_labels_path.exists():
        return None, "split unavailable"
    try:
        columns = [n for n in NOT_OBSERVABLE_FEATURES if n in names]
        frame = pd.read_parquet(train_split_path, columns=columns)
        labels = pd.read_parquet(train_labels_path)
    except Exception:
        return None, "split unreadable"
    if labels.shape[1] == 0:
        return None, "split has no label column"
    label_col = labels.columns[0]
    mask = labels[label_col] == BENIGN_LABEL
    benign_index = labels.index[mask]
    benign = frame.loc[frame.index.isin(benign_index)]
    if benign.empty:
        return None, "split has no benign rows"
    scaled_median = benign.median()
    if scaled_median.isna().any():
        return None, "benign medians undefined"
    values = scaled_median.to_numpy(dtype=np.float64)
    mean_ = getattr(scaler, "mean_", None)
    scale_ = getattr(scaler, "scale_", None)
    if mean_ is None or scale_ is None:
        return None, "scaler is not invertible"
    idx = [names.index(n) for n in columns]
    raw = values * np.asarray(scale_, dtype=np.float64)[idx] + np.asarray(mean_, dtype=np.float64)[idx]
    defaults = {n: float(v) for n, v in zip(columns, raw)}
    return defaults, DEFAULT_POLICY_BENIGN


_contract_cache: Dict[str, FeatureContract] = {}
_contract_lock = threading.Lock()


def load_contract() -> FeatureContract:
    with _contract_lock:
        if "contract" not in _contract_cache:
            _contract_cache["contract"] = FeatureContract.load()
        return _contract_cache["contract"]


@dataclass
class AdaptedFeatures:
    raw: Dict[str, float]
    model: Dict[str, float]
    feature_names: List[str]
    availability: Dict[str, Any] = field(default_factory=dict)


def _f(value: Any, default: float = 0.0) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(v):
        raise FeatureAdapterError(f"non-finite telemetry value: {value!r}")
    return v


def _int(value: Any, default: int = 0) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    if v < 0:
        raise FeatureAdapterError(f"negative count in telemetry: {value!r}")
    return v


def _protocol_of(event: Dict[str, Any]) -> str:
    return str(event.get("protocol") or "").upper()


def _event_type_of(event: Dict[str, Any]) -> str:
    return str(event.get("event_type") or "").lower()


def _build_raw(events: List[Dict[str, Any]], features: Dict[str, Any], contract: FeatureContract) -> Tuple[Dict[str, float], Dict[str, List[str]]]:
    derived: Dict[str, List[str]] = {}
    defaulted: Dict[str, List[str]] = {}

    def put(name: str, value: float, how: str) -> None:
        if how == "derived":
            derived.setdefault(name, []).append(how)
        else:
            defaulted.setdefault(name, []).append(how)

    timestamps = [_f(e.get("timestamp"), 0.0) for e in events]
    span = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    flow_duration = sum(_f(e.get("connection_duration"), 0.0) for e in events)
    packets = sum(_int(e.get("packet_count")) for e in events)
    total_bytes = sum(_int(e.get("byte_count")) for e in events)
    protocols = [_protocol_of(e) for e in events]
    event_types = [_event_type_of(e) for e in events]

    per_event_avgs: List[float] = []
    for e in events:
        pk = _int(e.get("packet_count"))
        if pk > 0:
            per_event_avgs.append(_int(e.get("byte_count")) / pk)

    if packets > 0 and per_event_avgs:
        avg_size = total_bytes / packets
        min_size = min(per_event_avgs)
        max_size = max(per_event_avgs)
        std_size = float(np.std(np.array(per_event_avgs, dtype=float))) if len(per_event_avgs) > 1 else 0.0
        packet_stats_derivable = True
    else:
        avg_size = min_size = max_size = std_size = 0.0
        packet_stats_derivable = False

    rate = (packets / flow_duration) if flow_duration > 1e-9 else float(packets)
    # IAT is the median gap between consecutive events: a robust statistic
    # that keeps a single sparse follow-up event from distorting the
    # inter-arrival time of an otherwise regular exchange.
    gaps = sorted(timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1))
    if gaps:
        mid = len(gaps) // 2
        median_gap = float(gaps[mid]) if len(gaps) % 2 else (gaps[mid - 1] + gaps[mid]) / 2.0
    else:
        median_gap = 0.0
    iat_ns = median_gap * IAT_NANOSECONDS

    protocol_set = {p for p in protocols if p}
    byte_by_protocol: Dict[str, float] = {}
    first_seen: List[str] = []
    for e, p in zip(events, protocols):
        if not p:
            continue
        if p not in byte_by_protocol:
            byte_by_protocol[p] = 0.0
            first_seen.append(p)
        byte_by_protocol[p] += _int(e.get("byte_count"))
    if byte_by_protocol:
        dominant = sorted(byte_by_protocol.items(), key=lambda kv: (-kv[1], first_seen.index(kv[0])))[0][0]
    else:
        dominant = ""

    raw: Dict[str, float] = {}

    # --- directly derived from controlled telemetry -----------------------
    raw["flow_duration"] = flow_duration
    derived.setdefault("flow_duration", []).append("sum(connection_duration)")
    # "Duration" is the observation-window length (seconds between the first
    # and last event); "flow_duration" carries the connection time instead.
    raw["Duration"] = span
    derived.setdefault("Duration", []).append("window timestamp span")
    raw["Rate"] = rate
    derived.setdefault("Rate", []).append("total_packets / flow_duration")
    raw["Srate"] = rate
    derived.setdefault("Srate", []).append("identical to Rate (verified dataset identity)")
    raw["Tot sum"] = float(total_bytes)
    derived.setdefault("Tot sum", []).append("sum(byte_count) = sum of packet sizes")
    if packet_stats_derivable:
        raw["AVG"] = avg_size
        derived.setdefault("AVG", []).append("total_bytes / total_packets")
        raw["Min"] = min_size
        derived.setdefault("Min", []).append("min per-event mean packet size")
        raw["Max"] = max_size
        derived.setdefault("Max", []).append("max per-event mean packet size")
        raw["Std"] = std_size
        derived.setdefault("Std", []).append("std of per-event mean packet sizes")
        raw["Tot size"] = avg_size
        derived.setdefault("Tot size", []).append("AVG (dataset corr(Tot size, AVG)=0.938)")
    raw["IAT"] = iat_ns
    derived.setdefault("IAT", []).append("median inter-event gap in nanoseconds")

    if dominant in PROTOCOL_IANA:
        raw["Protocol Type"] = PROTOCOL_IANA[dominant]
        derived.setdefault("Protocol Type", []).append(f"IANA code of dominant protocol {dominant}")
    else:
        raw["Protocol Type"] = contract.controlled_defaults["Protocol Type"]

    # --- protocol indicators (window-level ANY) ---------------------------
    indicator_specs: Dict[str, Any] = {
        "HTTP": lambda s: "HTTP" in s,
        "HTTPS": lambda s: "HTTPS" in s,
        "DNS": lambda s: "DNS" in s,
        "SSH": lambda s: "SSH" in s,
        "TCP": lambda s: bool(s & TRANSPORT_TCP),
        "UDP": lambda s: bool(s & TRANSPORT_UDP),
        "DHCP": lambda s: "DHCP" in s,
        "ARP": lambda s: "ARP" in s,
        "ICMP": lambda s: "ICMP" in s,
        "IPv": lambda s: bool(s & IP_PROTOCOLS),
    }
    for name, test in indicator_specs.items():
        raw[name] = 1.0 if test(protocol_set) else 0.0
        derived.setdefault(name, []).append("window protocol presence")
    raw["LLC"] = raw["IPv"]
    derived.setdefault("LLC", []).append("IPv identity (verified: IPv==LLC in dataset)")

    # --- connection lifecycle flags (controlled-event semantics) ----------
    raw["fin_flag_number"] = 1.0 if any(t == "connection_closed" for t in event_types) else 0.0
    derived.setdefault("fin_flag_number", []).append("any connection_closed event (close => FIN)")
    raw["syn_flag_number"] = 1.0 if any(t == "connection_created" for t in event_types) else 0.0
    derived.setdefault("syn_flag_number", []).append("any connection_created event (open => SYN)")

    # --- not observable: controlled defaults ------------------------------
    not_observable = list(NOT_OBSERVABLE_FEATURES)
    for name in not_observable:
        raw[name] = contract.controlled_defaults[name]
        defaulted.setdefault(name, []).append("controlled default (NOT DIRECTLY OBSERVABLE)")
    if not packet_stats_derivable:
        for name in ("AVG", "Min", "Max", "Std", "Tot size"):
            raw[name] = contract.controlled_defaults[name]
            defaulted.setdefault(name, []).append("controlled default (no packets observed)")

    # --- contract assembly + validation ----------------------------------
    ordered: Dict[str, float] = {}
    for name in contract.feature_names:
        if name not in raw:
            raise FeatureAdapterError(f"feature {name!r} not produced by adapter")
        value = float(raw[name])
        if not math.isfinite(value):
            raise FeatureAdapterError(f"feature {name!r} is not finite")
        ordered[name] = value
    if len(ordered) != EXPECTED_FEATURE_COUNT:
        raise FeatureAdapterError(f"adapter produced {len(ordered)} features, expected {EXPECTED_FEATURE_COUNT}")

    availability = {
        "total": len(ordered),
        "derived_count": sum(1 for k in ordered if k in derived),
        "controlled_default_count": sum(1 for k in ordered if k in defaulted),
        "derived_features": sorted(derived.keys()),
        "controlled_default_features": sorted(defaulted.keys()),
        "not_directly_observable": sorted(not_observable),
        "default_policy": contract.default_policy,
    }
    return ordered, availability


def adapt_window(features: Dict[str, Any], events: List[Dict[str, Any]]) -> AdaptedFeatures:
    """Map one aggregated monitoring window to the 41-feature model contract.

    Produces raw-space values derived deterministically from the controlled
    telemetry, applies the Phase 2 StandardScaler, and validates count, order
    and finiteness before returning the model-space vector.
    """
    contract = load_contract()
    evs = list(events or [])
    raw, availability = _build_raw(evs, features or {}, contract)

    names = list(contract.feature_names)
    frame = pd.DataFrame([[raw[n] for n in names]], columns=names, dtype=np.float64)
    if frame.shape != (1, EXPECTED_FEATURE_COUNT):
        raise FeatureAdapterError(f"unexpected vector shape {frame.shape}")
    scaled = contract.scaler.transform(frame)
    arr = np.asarray(scaled, dtype=float).reshape(-1)
    if arr.size != EXPECTED_FEATURE_COUNT:
        raise FeatureAdapterError("scaler returned wrong feature count")
    if not np.all(np.isfinite(arr)):
        raise FeatureAdapterError("scaler produced non-finite values")

    model = {n: float(v) for n, v in zip(names, arr)}
    return AdaptedFeatures(raw=raw, model=model, feature_names=names, availability=availability)


def transform_feature_dict(features: Dict[str, Any]) -> AdaptedFeatures:
    """Transform a RAW dataset-space feature mapping into the model-space vector.

    The deployed Phase 3/4 models consume the *scaled* Phase 2 feature contract,
    so an already-scaled vector must never be passed here (it would be scaled a
    second time). This is the single transform used by
    ``POST /api/v1/detection/analyze``; the monitoring path instead derives raw
    features from controlled telemetry in :func:`adapt_window` and shares the
    same contract + scaler.

    Input contract (explicit):
    * values are RAW dataset-space units (e.g. ``IAT`` in nanoseconds,
      ``Protocol Type`` as the IANA code), in any order;
    * features that are absent or non-finite are imputed with the contract's
      fitted defaults (``controlled_defaults``) and reported as missing;
    * the result is the 41-value vector in the contract's feature order,
      transformed exactly once by the Phase 2 ``StandardScaler``.
    """
    contract = load_contract()
    src = dict(features or {})
    raw: Dict[str, float] = {}
    imputed: List[str] = []
    for name in contract.feature_names:
        if name in src:
            try:
                value = float(src[name])
            except (TypeError, ValueError):
                value = math.nan
            if not math.isfinite(value):
                value = float(contract.controlled_defaults[name])
                imputed.append(name)
        else:
            value = float(contract.controlled_defaults[name])
            imputed.append(name)
        raw[name] = value

    frame = pd.DataFrame(
        [[raw[n] for n in contract.feature_names]],
        columns=list(contract.feature_names),
        dtype=np.float64,
    )
    scaled = contract.scaler.transform(frame)
    arr = np.asarray(scaled, dtype=float).reshape(-1)
    if arr.size != EXPECTED_FEATURE_COUNT:
        raise FeatureAdapterError("scaler returned wrong feature count")
    if not np.all(np.isfinite(arr)):
        raise FeatureAdapterError("scaler produced non-finite values")

    model = {n: float(v) for n, v in zip(contract.feature_names, arr)}
    availability = {
        "total": len(contract.feature_names),
        "missing_count": len(imputed),
        "imputed_features": sorted(imputed),
        "default_policy": contract.default_policy,
    }
    return AdaptedFeatures(
        raw=raw,
        model=model,
        feature_names=list(contract.feature_names),
        availability=availability,
    )
