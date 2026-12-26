"""Phase 15 held-out unknown-attack experiment - runner scaffold.

IMPORTANT - EXECUTION GATE
--------------------------
This module SCAPFOLDS the experiment. Nothing here runs training, inference,
threshold selection or the full dataset experiment until ``Phase15Config.execute``
is explicitly ``True``. ``python -m ml.heldout.run_phase15`` performs a dry-run
plan only. ``run_experiment`` raises :class:`Phase15ExecutionBlocked` when the
gate is off. The gate exists so a reviewer approves before any heavy computation.

Design: explicit stage separation
---------------------------------
The experiment is decomposed into stages with strict data flow, mirroring the
leakage discipline of `run_phase3.py` / `run_phase4.py` but under the
*deleted-class* protocol:

1.  prepare        - reproduce the Phase 2 split (``ml.heldout.split``), build
                     row partitions, run every row-membership assertion.
2.  fit_classifier - Random Forest (benign vs permitted-malicious) fitted ONLY
                     on permitted TRAIN rows; preprocessing (scaler) fitted ONLY
                     on those same rows.
3.  threshold      - threshold sweep + selection on permitted VALIDATION rows ONLY.
4.  score_heldout  - frozen classifier + frozen threshold on held-out (unknown)
                     test rows + benign test rows; metrics + NN near-duplicate
                     screen of held-out rows against permitted train rows.
5.  gcae_threshold - RE-SELECT the frozen GCAE anomaly threshold using permitted
                     VALIDATION rows only, entirely in the model's native
                     feature space (original Phase 2 scaler). Held-out classes
                     never influence the trade-off.
6.  gcae_score     - the frozen GCAE scored on the same held-out test slice.
7.  control        - frozen production Phase 3 detector scored on the same
                     held-out test slice (known-working baseline that HAS seen
                     these classes).
8.  report         - write every artifact under NEW phase15_* names.

Row membership (requirement: explicit assertions before any fit/threshold step)
-------------------------------------------------------------------------------
Every partition carries its source split plus stable post-dedup row identities
(from ``ml.heldout.split.ReproducedSplits``). The guards in this module assert:

* permitted train/validation partitions contain NO held-out class rows,
* held-out rows appear ONLY in the held-out test partition,
* row identities are disjoint across train/val/test and unique,
* benign test rows are a subset of the permitted test partition,
* a fit block is a non-empty train-split partition with no held-out labels,
* a threshold block is a non-empty validation-split partition with no held-out labels.

GCAE scaler compatibility (requirement)
---------------------------------------
The frozen Phase 4 GCAE was trained on features scaled by the ORIGINAL Phase 2
scaler (``data/processed/scaler.pkl``, fitted on the original full X_train). It
must NEVER silently receive features transformed by a differently-fitted scaler.
Every block scored by the GCAE / Phase 3 control is gated through a
:class:`ScalerBinding` whose ``fitted_on`` must be ``original_X_train``; the
classifier experiment blocks are gated to ``permitted_train_partition``. The
guards ``validate_scaler_binding`` / ``assert_gcae_block_scaler`` raise
:class:`ScalerIdentityError` on any mismatch, so the two feature spaces cannot
be mixed.

Output safety (requirement)
---------------------------
Every experimental artifact uses a new ``phase15_*`` name under the configured
output directory and passes :func:`fresh_output_path`, which rejects reserved
production artifact filenames and any existing file (unless ``overwrite``).
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np
import pandas as pd

from ml.classification.utils import load_phase2_metadata
from ml.heldout.evaluate import (
    BENIGN_CLASS_NAME,
    evaluate_heldout,
    near_duplicate_summary,
    nearest_neighbour_distances,
)
from ml.heldout.split import (
    DEFAULT_CSV_PATH,
    DEFAULT_RANDOM_STATE,
    ReproducedSplits,
    load_raw_dataset,
    reproduce_split,
    verify_reproduction,
)

# --------------------------------------------------------------------------- #
# defaults and errors
# --------------------------------------------------------------------------- #

#: Primary held-out set (audit-recommended): the Recon family + DNS spoofing.
PRIMARY_HELDOUT_CLASSES: Tuple[str, ...] = (
    "Recon-HostDiscovery",
    "Recon-OSScan",
    "Recon-PingSweep",
    "Recon-PortScan",
    "DNS_Spoofing",
)

#: Sanity held-out set: the Mirai family.
SANITY_HELDOUT_CLASSES: Tuple[str, ...] = (
    "Mirai-greeth_flood",
    "Mirai-greip_flood",
    "Mirai-udpplain",
)

#: Threshold candidates, identical to Phase 3's preregistered candidates.
SWEEP_THRESHOLDS: Tuple[float, ...] = (
    0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45, 0.50,
    0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95,
)

#: Classifier threshold constraints (same as Phase 3).
MIN_MALICIOUS_RECALL = 0.99
MIN_BENIGN_PRECISION = 0.90

#: GCAE threshold feasibility constraints (same as Phase 4).
MIN_ANOMALY_RECALL = 0.90
MAX_ANOMALY_FALSE_POSITIVE_RATE = 0.10

PHASE15_OUTPUT_PREFIX = "phase15_"

#: Where experiment scaler statistics may legitimately come from.
FITTED_ON_ORIGINAL = "original_X_train"
FITTED_ON_PERMITTED = "permitted_train_partition"


class Phase15Error(Exception):
    """Base error for the Phase 15 runner."""


class MembershipError(Phase15Error):
    """Row-membership assertion failed (held-out rows where they must not be)."""


class ScalerIdentityError(Phase15Error):
    """A block would be scored with a scaler different from the model's."""


class OutputPathError(Phase15Error):
    """Output path would collide with a reserved/existing artifact."""


class Phase15ExecutionBlocked(Phase15Error):
    """Execution gate is off (``Phase15Config.execute`` is False)."""


#: Production artifact filenames that experimental outputs must never overwrite.
RESERVED_ARTIFACT_NAMES: frozenset = frozenset(
    {
        # Phase 2 preprocessing
        "preprocessing_metadata.json", "scaler.pkl",
        "X_train.parquet", "X_val.parquet", "X_test.parquet",
        "y_train.parquet", "y_val.parquet", "y_test.parquet", "X_processed.parquet",
        # Phase 3 classification
        "phase3_results.json", "phase3_threshold_sweep.csv",
        "known_threat_binary_rf.pkl", "known_threat_binary_rf_metadata.json",
        "known_threat_feature_importance.csv",
        "phase3_validation_per_attack_breakdown.csv", "phase3_test_per_attack_breakdown.csv",
        # Phase 4 anomaly
        "phase4_results.json",
        "gcae_unknown_anomaly.pt", "gcae_unknown_anomaly_metadata.json",
        "autoencoder_baseline.pt", "autoencoder_baseline_metadata.json",
        "gcae_validation_scores.csv", "gcae_test_scores.csv",
        "gcae_threshold_candidates.csv", "autoencoder_baseline_test_scores.csv",
        "gcae_attack_class_analysis.csv", "autoencoder_baseline_attack_class_analysis.csv",
        # Phase 15 split audit (subtask 1)
        "phase15_split_membership.json",
    }
)


# --------------------------------------------------------------------------- #
# configuration
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Phase15Config:
    """Replayable experiment configuration.

    ``experiment_tag`` selects which held-out set is evaluated:
    ``"primary"`` -> Recon + DNS_Spoofing, ``"sanity"`` -> Mirai.
    ``execute`` is the execution gate; it is False by default on purpose.
    """

    random_state: int = DEFAULT_RANDOM_STATE
    benign_class: str = BENIGN_CLASS_NAME
    experiment_tag: str = "primary"
    primary_heldout_classes: Tuple[str, ...] = PRIMARY_HELDOUT_CLASSES
    sanity_heldout_classes: Tuple[str, ...] = SANITY_HELDOUT_CLASSES
    sweep_thresholds: Tuple[float, ...] = SWEEP_THRESHOLDS
    min_malicious_recall: float = MIN_MALICIOUS_RECALL
    min_benign_precision: float = MIN_BENIGN_PRECISION
    min_anomaly_recall: float = MIN_ANOMALY_RECALL
    max_anomaly_false_positive_rate: float = MAX_ANOMALY_FALSE_POSITIVE_RATE
    output_dir: str | Path = Path("data/phase15_heldout")
    execute: bool = False

    def heldout_classes(self) -> Tuple[str, ...]:
        if self.experiment_tag == "primary":
            return self.primary_heldout_classes
        if self.experiment_tag == "sanity":
            return self.sanity_heldout_classes
        raise Phase15Error(
            f"unknown experiment_tag {self.experiment_tag!r} "
            f"(expected 'primary' or 'sanity')"
        )

    def heldout_set(self) -> frozenset:
        return frozenset(self.heldout_classes())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "random_state": self.random_state,
            "benign_class": self.benign_class,
            "experiment_tag": self.experiment_tag,
            "heldout_classes": list(self.heldout_classes()),
            "sweep_thresholds": list(self.sweep_thresholds),
            "min_malicious_recall": self.min_malicious_recall,
            "min_benign_precision": self.min_benign_precision,
            "min_anomaly_recall": self.min_anomaly_recall,
            "max_anomaly_false_positive_rate": self.max_anomaly_false_positive_rate,
            "output_dir": str(self.output_dir),
            "execute": self.execute,
        }


def validate_config(config: Phase15Config, meta: Optional[Dict[str, Any]] = None) -> List[str]:
    """Return a list of configuration problems (empty = valid)."""
    problems: List[str] = []
    heldout = config.heldout_classes()

    if config.benign_class in set(heldout):
        problems.append(f"benign class {config.benign_class!r} must not be held out")
    if not heldout:
        problems.append("heldout_classes is empty")

    if not (0.0 < config.min_malicious_recall <= 1.0):
        problems.append(f"min_malicious_recall out of range: {config.min_malicious_recall}")
    if not (0.0 < config.min_benign_precision <= 1.0):
        problems.append(f"min_benign_precision out of range: {config.min_benign_precision}")
    if not (0.0 < config.min_anomaly_recall <= 1.0):
        problems.append(f"min_anomaly_recall out of range: {config.min_anomaly_recall}")
    if not (0.0 <= config.max_anomaly_false_positive_rate <= 1.0):
        problems.append(
            f"max_anomaly_false_positive_rate out of range: "
            f"{config.max_anomaly_false_positive_rate}"
        )

    if meta is not None:
        known = set(meta.get("class_distribution", {}).keys())
        for c in heldout:
            if c not in known:
                problems.append(f"held-out class {c!r} not found in dataset metadata")
        for c in set(config.primary_heldout_classes) | set(config.sanity_heldout_classes):
            if c not in known:
                problems.append(f"configured class {c!r} not found in dataset metadata")
    return problems


# --------------------------------------------------------------------------- #
# scaler identity (requirement 8)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ScalerBinding:
    """Declaration of which fitted statistics a feature block was scaled with."""

    name: str
    fitted_on: str  # FITTED_ON_ORIGINAL or FITTED_ON_PERMITTED
    provenance: str = ""


def validate_scaler_binding(
    binding: ScalerBinding,
    expected_fitted_on: str,
    context: str = "scoring block",
) -> None:
    """Raise :class:`ScalerIdentityError` unless the binding matches expectation."""
    if binding.fitted_on != expected_fitted_on:
        raise ScalerIdentityError(
            f"{context}: block scaled with {binding.name!r} "
            f"(fitted_on={binding.fitted_on!r}) but expected fitted_on="
            f"{expected_fitted_on!r}. A model must only ever receive features "
            f"transformed by the exact scaler it was trained under."
        )


def assert_gcae_block_scaler(binding: ScalerBinding, context: str = "gcae_scoring") -> None:
    """Requirement 8: frozen Phase 4 GCAE lives in the ORIGINAL Phase 2 space.

    The GCAE was trained on features scaled by ``data/processed/scaler.pkl``
    (fitted on the original X_train, which included all 34 classes). Any block
    scored by it must be in that exact space. Blocks scaled by the experiment's
    permitted-train scaler are rejected here.
    """
    validate_scaler_binding(binding, FITTED_ON_ORIGINAL, context=context)


# --------------------------------------------------------------------------- #
# row partitions and membership guards
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Partition:
    """A row subset with explicit provenance: source split + stable row ids."""

    name: str
    source_split: str  # "train" | "val" | "test"
    row_ids: np.ndarray  # stable post-dedup row identifiers (int64)
    labels: np.ndarray  # original 34-class labels (object)
    features_raw: pd.DataFrame  # imputed RAW features (pre-scaling), same rows
    features_unimputed: pd.DataFrame = field(default_factory=pd.DataFrame)
    """RAW features BEFORE Phase 2 train-median imputation (NaN where missing).

    Carried so the experiment's classifier path can fit imputation on permitted
    TRAIN rows only, instead of inheriting Phase 2 medians that were computed on
    the full train split (which still contains held-out class rows).
    """

    def __len__(self) -> int:
        return int(len(self.labels))

    def summary(self) -> Dict[str, Any]:
        from collections import Counter

        counts = Counter(map(str, self.labels.tolist()))
        return {
            "name": self.name,
            "source_split": self.source_split,
            "rows": len(self),
            "label_counts": {str(k): int(v) for k, v in sorted(counts.items())},
        }


def build_partitions(rep: ReproducedSplits, config: Phase15Config) -> Dict[str, Partition]:
    """Partition each split into permitted / held-out / benign subsets.

    * permitted_train  = train rows whose label is NOT held out
    * permitted_val    = val   rows whose label is NOT held out
    * heldout_test     = test  rows whose label IS held out
    * benign_test      = test  rows with the benign label
    * permitted_test   = test  rows whose label is NOT held out

    Held-out rows therefore appear in NO training or validation partition.
    """
    if not isinstance(rep, ReproducedSplits):
        raise Phase15Error(
            "build_partitions requires an ml.heldout.split.ReproducedSplits "
            "(use reproduce_split() on the raw CSV; contracts verified in subtask 1)."
        )

    heldout = config.heldout_set()

    def _slice(split: str, mask: np.ndarray, name: str) -> Partition:
        pre_impute = rep.features_raw_pre_impute.get(split)
        return Partition(
            name=name,
            source_split=split,
            row_ids=np.asarray(rep.row_ids[split][mask], dtype=np.int64),
            labels=np.asarray(rep.labels[split][mask], dtype=object),
            features_raw=rep.features_raw[split].loc[mask].reset_index(drop=True),
            features_unimputed=(
                pre_impute.loc[mask].reset_index(drop=True)
                if pre_impute is not None
                else pd.DataFrame()
            ),
        )

    train_labels = np.asarray(rep.labels["train"], dtype=object)
    val_labels = np.asarray(rep.labels["val"], dtype=object)
    test_labels = np.asarray(rep.labels["test"], dtype=object)

    not_heldout_train = ~np.isin(train_labels, np.array(sorted(heldout), dtype=object))
    not_heldout_val = ~np.isin(val_labels, np.array(sorted(heldout), dtype=object))
    not_heldout_test = ~np.isin(test_labels, np.array(sorted(heldout), dtype=object))
    is_heldout_test = np.isin(test_labels, np.array(sorted(heldout), dtype=object))
    is_benign_test = test_labels == config.benign_class

    return {
        "permitted_train": _slice("train", not_heldout_train, "permitted_train"),
        "permitted_val": _slice("val", not_heldout_val, "permitted_val"),
        "heldout_test": _slice("test", is_heldout_test, "heldout_test"),
        "benign_test": _slice("test", is_benign_test, "benign_test"),
        "permitted_test": _slice("test", not_heldout_test, "permitted_test"),
    }


def assert_no_heldout_rows(partition: Partition, config: Phase15Config, context: str = "") -> None:
    present = set(map(str, partition.labels.tolist()))
    overlap = present & config.heldout_set()
    if overlap:
        raise MembershipError(
            f"{context}: partition {partition.name!r} contains held-out class rows "
            f"where none are permitted: {sorted(overlap)}"
        )


def assert_source_split(partition: Partition, expected: str, context: str = "") -> None:
    if partition.source_split != expected:
        raise MembershipError(
            f"{context}: partition {partition.name!r} has source_split="
            f"{partition.source_split!r} but expected {expected!r}"
        )


def assert_fit_block_safe(partition: Partition, config: Phase15Config, context: str = "classifier_fit") -> None:
    """Requirement: row-membership assertion immediately before ANY fit."""
    assert_source_split(partition, "train", context)
    assert_no_heldout_rows(partition, config, context)
    if len(partition) == 0:
        raise MembershipError(f"{context}: fit block for {partition.name!r} is empty")


def assert_threshold_block_safe(
    partition: Partition, config: Phase15Config, context: str = "threshold_selection"
) -> None:
    """Requirement: row-membership assertion immediately before threshold selection."""
    assert_source_split(partition, "val", context)
    assert_no_heldout_rows(partition, config, context)
    if len(partition) == 0:
        raise MembershipError(f"{context}: threshold block for {partition.name!r} is empty")


def assert_scoring_block_safe(partition: Partition, config: Phase15Config, context: str = "heldout_scoring") -> None:
    """A scoring block must be from the test split (it MAY contain held-out rows)."""
    assert_source_split(partition, "test", context)


def assert_partition_relationships(partitions: Dict[str, Partition], config: Phase15Config) -> None:
    """Structural row-identity assertions across partitions."""

    # 1. train / val / test partitions share no row identities.
    splits = ["permitted_train", "permitted_val", "heldout_test", "permitted_test"]
    all_ids = np.concatenate([partitions[n].row_ids for n in splits])
    if len(np.unique(all_ids)) != len(all_ids):
        raise MembershipError(
            "row identities are not unique across train/val/test partitions; "
            "a row appears in more than one partition"
        )

    # 2. benign test rows are a proper subset of the permitted test partition.
    benign_ids = set(map(int, partitions["benign_test"].row_ids.tolist()))
    permitted_test_ids = set(map(int, partitions["permitted_test"].row_ids.tolist()))
    if not benign_ids.issubset(permitted_test_ids):
        raise MembershipError("benign_test rows are not a subset of permitted_test rows")

    # 3. held-out classes appear ONLY in the held-out test partition.
    for name in ("permitted_train", "permitted_val", "permitted_test", "benign_test"):
        assert_no_heldout_rows(partitions[name], config, context="partition_relationships")
    heldout_present = set(map(str, partitions["heldout_test"].labels.tolist())) & config.heldout_set()
    if not heldout_present:
        raise MembershipError(
            "heldout_test partition contains no held-out rows; experiment is vacuous"
        )


def build_partitions_and_assert(rep: ReproducedSplits, config: Phase15Config) -> Dict[str, Partition]:
    partitions = build_partitions(rep, config)
    assert_partition_relationships(partitions, config)
    return partitions


# --------------------------------------------------------------------------- #
# prepared experimental run
# --------------------------------------------------------------------------- #


@dataclass
class ExperimentalRun:
    """Prepared, verified partitions + scaler bindings + output plan."""

    config: Phase15Config
    partitions: Dict[str, Partition]
    scaler_bindings: Dict[str, ScalerBinding] = field(default_factory=dict)
    feature_names: List[str] = field(default_factory=list)
    classifier_imputer: Optional[pd.Series] = None
    """Column medians fitted on permitted TRAIN rows only (held-out rows never
    participate). This is the imputation statistic for the experiment's
    classifier path; the frozen GCAE / Phase 3 control keep the Phase 2
    (``original_X_train``) imputation via ``Partition.features_raw``."""

    processed_dir: str | Path = "data/processed"
    """The Phase 2 artifact directory that ``verify_reproduction`` was run
    against. Every subsequent frozen Phase 2 scaler/metadata load for this run
    uses this exact directory, so the verified split and the scaler applied to
    it can never come from different locations (fix M1)."""

    scaler_identity_reports: List[Dict[str, Any]] = field(default_factory=list)
    """Audit trail: one JSON-serializable report per frozen Phase 2 scaler
    validation call (threshold re-selection, GCAE scoring, production control)."""

    def features(self, name: str) -> pd.DataFrame:
        """Phase 2-imputed features (native space for frozen models)."""
        return self.partitions[name].features_raw[self.feature_names]

    def classifier_features(self, name: str) -> pd.DataFrame:
        """Features for the deleted-class classifier path.

        Uses the pre-imputation values and fills missing cells with
        ``classifier_imputer`` medians fitted on permitted TRAIN rows only, so
        held-out-derived Phase 2 imputation cannot influence the experiment's
        classifier preprocessing.

        Fails closed: the experimental classifier path REQUIRES the
        pre-imputation frames. Falling back to the Phase 2-imputed
        ``features_raw`` would silently reintroduce held-out-inclusive
        imputation, so a missing frame raises :class:`Phase15Error` instead.
        Frozen GCAE / Phase 3 stages deliberately use ``features_raw``.
        """
        part = self.partitions[name]
        source = part.features_unimputed
        if source is None or source.empty:
            raise Phase15Error(
                f"pre-imputation features are missing for partition {name!r}; the "
                "experimental classifier path requires them so Phase 2 "
                "(held-out-inclusive) imputation cannot leak in. Frozen GCAE / "
                "Phase 3 stages use Partition.features_raw instead."
            )
        frame = source[self.feature_names]
        if self.classifier_imputer is not None:
            frame = frame.fillna(self.classifier_imputer)
        return frame.reset_index(drop=True)


def output_paths(config: Phase15Config) -> Dict[str, Path]:
    """Every future experimental artifact lives under a NEW phase15_* directory."""
    base = Path(config.output_dir) / f"phase15_{config.experiment_tag}"
    return {
        "results_json": base / "phase15_experiment_results.json",
        "metadata_json": base / "phase15_experiment_metadata.json",
        "scores_csv": base / "phase15_heldout_scores.csv",
        "near_duplicate_summary_json": base / "phase15_near_duplicate_summary.json",
        "experiment_scaler_pkl": base / "phase15_permitted_train_scaler.pkl",
        "classifier_pkl": base / "phase15_deleted_class_classifier.pkl",
        "gcae_threshold_json": base / "phase15_gcae_reselected_threshold.json",
    }


def fresh_output_path(
    path: str | Path,
    reserved: Iterable[str] = RESERVED_ARTIFACT_NAMES,
    overwrite: bool = False,
) -> Path:
    """Validate ``path`` and create its parent directory; return the path.

    Rejects reserved production-artifact filenames and existing files (unless
    ``overwrite``). This is the only writer-side helper: it may create the
    parent directory. Use :func:`check_output_path` when you only want to
    validate a path without any filesystem side effect (dry-run planning).
    """
    p = check_output_path(path, reserved=reserved, overwrite=overwrite)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def check_output_path(
    path: str | Path,
    reserved: Iterable[str] = RESERVED_ARTIFACT_NAMES,
    overwrite: bool = False,
) -> Path:
    """Validate an output path WITHOUT any filesystem side effect.

    Returns ``path`` if creating it would be safe; otherwise raises
    :class:`OutputPathError`. Unlike :func:`fresh_output_path`, this never
    creates directories, so dry-run planning stays side-effect-free.
    """
    p = Path(path)
    if p.name in set(reserved):
        raise OutputPathError(
            f"refusing to write reserved artifact filename {p.name!r}"
        )
    if p.exists() and not overwrite:
        raise OutputPathError(f"output already exists (refusing to overwrite): {p}")
    return p


def prepare(
    rep: ReproducedSplits,
    config: Phase15Config,
    processed_dir: str | Path = "data/processed",
) -> ExperimentalRun:
    """Stage 1: partitions + membership assertions + scaler bindings.

    ``processed_dir`` must be the exact directory ``verify_reproduction`` was
    run against; it is recorded on the run so every later frozen Phase 2
    scaler/metadata load uses the same location (fix M1).
    """
    partitions = build_partitions_and_assert(rep, config)

    # Imputation statistic for the classifier path is fitted on permitted TRAIN
    # rows ONLY. Using the pre-imputation frame keeps held-out class rows (which
    # are present in the reproduced train split) from influencing it. Fails
    # closed (fix M2): a missing pre-imputation frame must not silently fall
    # back to the Phase 2 (held-out-inclusive) imputation.
    train_block = partitions["permitted_train"]
    impute_source = train_block.features_unimputed
    if impute_source is None or impute_source.empty:
        raise Phase15Error(
            "pre-imputation features are missing for permitted_train; the "
            "classifier imputer must be fitted on permitted TRAIN rows only, so "
            "the Phase 2 (held-out-inclusive) features_raw cannot be used."
        )
    classifier_imputer = impute_source.median(numeric_only=True)

    return ExperimentalRun(
        config=config,
        partitions=partitions,
        scaler_bindings={
            # Classifier experiment: preprocessing fitted on permitted TRAIN only.
            "classifier": ScalerBinding(
                name="phase15_permitted_train_scaler",
                fitted_on=FITTED_ON_PERMITTED,
                provenance=(
                    "fit by the experiment on permitted TRAIN rows only; "
                    "held-out class rows never participate in this scaler."
                ),
            ),
            # Phase 3/4 production artifacts: native space is the frozen Phase 2 scaler.
            "phase2_original": ScalerBinding(
                name="data/processed/scaler.pkl",
                fitted_on=FITTED_ON_ORIGINAL,
                provenance=(
                    "frozen Phase 2 StandardScaler fit on the original X_train; "
                    "the exact space the Phase 3 RF and Phase 4 GCAE were trained in."
                ),
            ),
        },
        feature_names=list(rep.feature_names),
        classifier_imputer=classifier_imputer,
        processed_dir=processed_dir,
    )


# --------------------------------------------------------------------------- #
# classifier stages (deleted-class protocol)
# --------------------------------------------------------------------------- #


@dataclass
class FittedClassifier:
    """Frozen classifier + its permitted-train-fitted scaler/imputer."""

    trained: Any  # ml.classification.train.TrainedModel
    scaler: Any  # sklearn.preprocessing.StandardScaler / train-fitted
    binding: ScalerBinding
    feature_names: List[str]
    imputer: Optional[pd.Series] = None


def fit_classifier(run: ExperimentalRun, config: Optional[Phase15Config] = None) -> FittedClassifier:
    """Stage 2: train the deleted-class classifier on permitted TRAIN rows only.

    The first statement is the row-membership assertion required before any fit.
    Imputation medians and the preprocessing scaler are both fitted on the SAME
    permitted train rows only.
    """
    cfg = config or run.config
    block = run.partitions["permitted_train"]
    assert_fit_block_safe(block, cfg, context="classifier_fit")

    from sklearn.preprocessing import StandardScaler

    from ml.classification.train import TrainingConfig, train_model
    from ml.classification.utils import derive_binary_labels

    binding = run.scaler_bindings["classifier"]
    validate_scaler_binding(binding, FITTED_ON_PERMITTED, context="classifier_fit")

    # Permitted-train-only imputation (never the full-train Phase 2 medians).
    X_raw = run.classifier_features("permitted_train")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_raw)  # fitted on permitted TRAIN rows only
    y_bin = derive_binary_labels(block.labels)

    trained = train_model(
        pd.DataFrame(X_scaled, columns=run.feature_names),
        y_bin,
        TrainingConfig(random_state=cfg.random_state),
        feature_names=run.feature_names,
    )
    return FittedClassifier(
        trained=trained,
        scaler=scaler,
        binding=binding,
        feature_names=list(run.feature_names),
        imputer=run.classifier_imputer,
    )


def select_classifier_threshold(
    run: ExperimentalRun,
    fitted: FittedClassifier,
    config: Optional[Phase15Config] = None,
) -> Dict[str, Any]:
    """Stage 3: threshold sweep on permitted VALIDATION rows only.

    The first statement is the row-membership assertion required before any
    threshold-selection operation. Held-out rows are absent from this block, so
    they cannot influence the selected operating point.
    """
    cfg = config or run.config
    block = run.partitions["permitted_val"]
    assert_threshold_block_safe(block, cfg, context="classifier_threshold")

    from ml.classification.evaluate import positive_probabilities, select_threshold, threshold_sweep
    from ml.classification.utils import derive_binary_labels

    validate_scaler_binding(fitted.binding, FITTED_ON_PERMITTED, context="classifier_threshold")

    X_val = fitted.scaler.transform(run.classifier_features("permitted_val"))
    val_proba = positive_probabilities(fitted.trained.model, X_val)
    y_val_bin = derive_binary_labels(block.labels)

    sweep = threshold_sweep(y_val_bin, val_proba, list(cfg.sweep_thresholds))
    selection = select_threshold(
        sweep,
        min_malicious_recall=cfg.min_malicious_recall,
        min_benign_precision=cfg.min_benign_precision,
    )
    selection["selected_on_split"] = "permitted_validation_only"
    selection["heldout_classes_excluded_from_selection"] = sorted(cfg.heldout_classes())
    return selection


@dataclass
class ClassifierHeldoutResult:
    """Held-out evaluation of the deleted-class classifier."""

    threshold: float
    evaluation: Any  # ml.heldout.evaluate.HeldoutEvaluation
    near_duplicate_summary: Dict[str, Any]
    scored_partition_rows: int
    scores: Any = None  # per-row DataFrame (benign + held-out), for the CSV

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threshold": float(self.threshold),
            "evaluation": self.evaluation.to_dict(),
            "near_duplicate_summary": self.near_duplicate_summary,
            "scored_partition_rows": int(self.scored_partition_rows),
        }


def score_heldout_classifier(
    run: ExperimentalRun,
    fitted: FittedClassifier,
    threshold: float,
    config: Optional[Phase15Config] = None,
) -> ClassifierHeldoutResult:
    """Stage 4: score held-out (unknown) test rows + benign test rows.

    Uses the frozen classifier + frozen threshold. The NN near-duplicate screen
    measures held-out test rows against permitted training rows in the SAME
    classifier feature space (experiment scaler).
    """
    cfg = config or run.config
    ho = run.partitions["heldout_test"]
    benign = run.partitions["benign_test"]
    assert_scoring_block_safe(ho, cfg, context="heldout_classifier_scoring")
    assert_scoring_block_safe(benign, cfg, context="heldout_classifier_scoring")
    validate_scaler_binding(fitted.binding, FITTED_ON_PERMITTED, context="heldout_classifier_scoring")

    if len(ho) == 0:
        raise MembershipError("heldout_test partition is empty - nothing to evaluate")

    from ml.classification.evaluate import positive_probabilities, predict_from_threshold
    from ml.classification.utils import MALICIOUS

    slice_labels = np.concatenate([benign.labels, ho.labels])
    X_raw = pd.concat(
        [run.classifier_features("benign_test"), run.classifier_features("heldout_test")],
        ignore_index=True,
    )
    X_scaled = fitted.scaler.transform(X_raw)

    proba = positive_probabilities(fitted.trained.model, X_scaled)
    pred = predict_from_threshold(proba, float(threshold))
    flag = pred == MALICIOUS

    evaluation = evaluate_heldout(
        slice_labels,
        flag,
        heldout_classes=cfg.heldout_classes(),
        benign_class_name=cfg.benign_class,
    )

    # NN near-duplicate screen: held-out test rows vs permitted train rows.
    ref = fitted.scaler.transform(run.classifier_features("permitted_train"))
    queries = X_scaled[len(benign):]
    dist, _idx = nearest_neighbour_distances(
        np.asarray(queries, dtype=np.float64), np.asarray(ref, dtype=np.float64)
    )
    nn_summary = near_duplicate_summary(dist)

    scores = pd.DataFrame(
        {
            "row_position": np.arange(len(slice_labels)),
            "label": [str(v) for v in slice_labels],
            "is_heldout": np.isin(slice_labels, np.array(sorted(cfg.heldout_set()), dtype=object)),
            "malicious_probability": np.asarray(proba, dtype=float),
            "flagged_malicious": flag.astype(bool),
        }
    )
    return ClassifierHeldoutResult(
        threshold=float(threshold),
        evaluation=evaluation,
        near_duplicate_summary=nn_summary,
        scored_partition_rows=int(len(slice_labels)),
        scores=scores,
    )


# --------------------------------------------------------------------------- #
# GCAE reuse stages (frozen artifact; native Phase 2 feature space)
# --------------------------------------------------------------------------- #

GCAE_DEFAULT_MODEL_PATH = Path("data/models/gcae_unknown_anomaly.pt")
GCAE_DEFAULT_METADATA_PATH = Path("data/models/gcae_unknown_anomaly_metadata.json")
PHASE3_DEFAULT_MODEL_PATH = Path("data/models/known_threat_binary_rf.pkl")
PHASE3_DEFAULT_METADATA_PATH = Path("data/models/known_threat_binary_rf_metadata.json")


def _load_phase2_scaler(processed_dir: str | Path = "data/processed"):
    import pickle

    path = Path(processed_dir) / "scaler.pkl"
    if not path.exists():
        raise FileNotFoundError(
            f"Phase 2 scaler not found at {path}; the frozen GCAE/Phase 3 control "
            f"require the exact scaler they were trained under."
        )
    with open(path, "rb") as fh:
        return pickle.load(fh)


def validate_phase2_scaler_identity(
    scaler: Any,
    run: ExperimentalRun,
    meta: Optional[Dict[str, Any]] = None,
    context: str = "phase2_scaler_identity",
) -> Dict[str, Any]:
    """Verify the loaded Phase 2 scaler against the recorded Phase 2 metadata.

    What this CAN check from the shipped metadata
    (``data/processed/preprocessing_metadata.json``):
      * the loaded object really is a ``sklearn`` ``StandardScaler``;
      * its ``with_mean``/``with_std`` parameters match the recorded ones;
      * the reproduced feature order equals the metadata ``feature_names``
        order, so a scaler fitted on those columns is applied to the right
        columns (feature-order check);
      * the fitted dimensionality (``n_features_in_``) matches the metadata;
      * the scaler is actually fitted (has ``mean_``/``scale_``).

    What it CANNOT check - and therefore must not be claimed: the metadata does
    NOT record the fitted ``mean_``/``scale_`` vectors, so coefficient-level
    identity with the scaler used at Phase 2/3/4 training time cannot be proven
    from metadata alone. The returned report marks this explicitly.
    """
    from sklearn.preprocessing import StandardScaler

    if meta is None:
        meta = load_phase2_metadata(getattr(run, "processed_dir", "data/processed"))

    if not isinstance(scaler, StandardScaler):
        raise ScalerIdentityError(
            f"{context}: loaded object is {type(scaler).__name__!r}; expected a "
            f"fitted sklearn StandardScaler"
        )

    params = meta.get("scaler_params", {}) or {}
    for name in ("with_mean", "with_std"):
        if name in params and bool(getattr(scaler, name, None)) != bool(params[name]):
            raise ScalerIdentityError(
                f"{context}: scaler {name}={getattr(scaler, name, None)!r} does not "
                f"match Phase 2 metadata {name}={params[name]!r}"
            )

    expected_features = list(meta.get("feature_names", []) or [])
    if not expected_features:
        raise ScalerIdentityError(
            f"{context}: Phase 2 metadata records no feature_names, so feature "
            f"order cannot be verified; refusing to trust the scaler"
        )
    if list(run.feature_names) != expected_features:
        raise ScalerIdentityError(
            f"{context}: reproduced feature order does not match the Phase 2 "
            f"metadata feature order; the saved scaler would be applied to the "
            f"wrong columns (reproduced={list(run.feature_names)} vs "
            f"metadata={expected_features})"
        )

    n_in = getattr(scaler, "n_features_in_", None)
    if n_in is not None and int(n_in) != len(expected_features):
        raise ScalerIdentityError(
            f"{context}: scaler was fitted on {int(n_in)} features but Phase 2 "
            f"metadata records {len(expected_features)}"
        )

    if getattr(scaler, "mean_", None) is None or getattr(scaler, "scale_", None) is None:
        raise ScalerIdentityError(
            f"{context}: Phase 2 scaler has no fitted mean_/scale_ vectors"
        )

    return {
        "type": type(scaler).__name__,
        "with_mean": bool(getattr(scaler, "with_mean", False)),
        "with_std": bool(getattr(scaler, "with_std", False)),
        "n_features_in": int(n_in) if n_in is not None else None,
        "feature_order_verified_against_metadata": True,
        "coefficients_verified": False,
        "note": (
            "Phase 2 metadata records scaler type/params/feature order but NOT the "
            "fitted mean_/scale_ values, so coefficient-level identity with the "
            "training-time scaler cannot be proven from metadata alone."
        ),
    }


def load_validated_phase2_scaler(
    run: ExperimentalRun, context: str = "phase2_scaler_identity"
) -> Any:
    """Load the frozen Phase 2 scaler from the run's verified ``processed_dir``.

    Fix M1: the scaler directory is taken from the run (the same directory
    ``verify_reproduction`` validated), never a hard-coded default, so the
    verified split and the scaler applied to it cannot diverge. Fix M4: the
    identity report is appended to ``run.scaler_identity_reports`` so it can be
    persisted in the experiment metadata.
    """
    processed_dir = getattr(run, "processed_dir", "data/processed")
    scaler = _load_phase2_scaler(processed_dir)
    report = validate_phase2_scaler_identity(scaler, run, context=context)
    reports = getattr(run, "scaler_identity_reports", None)
    if isinstance(reports, list):
        reports.append({"context": context, **report})
    return scaler


def _assert_gcae_feature_schema(detector, run: ExperimentalRun) -> None:
    if list(detector.feature_names) != run.feature_names:
        raise ScalerIdentityError(
            "frozen GCAE feature schema does not match the reproduced Phase 2 "
            f"feature order: model={list(detector.feature_names)} vs "
            f"reproduced={run.feature_names}"
        )


def gcae_reselect_threshold(
    run: ExperimentalRun,
    detector: Any,  # ml.anomaly.predict.AnomalyDetector (frozen)
    config: Optional[Phase15Config] = None,
) -> Dict[str, Any]:
    """Stage 5: RE-SELECT the GCAE anomaly threshold on permitted-validation rows.

    The frozen Phase 4 GCAE's operating threshold was tuned against the FULL
    validation split (including every attack class). Under the deleted-class
    protocol the trade-off must be restricted to permitted classes only, so the
    threshold is re-derived here from:
      * candidate thresholds = percentiles of benign-validation reconstruction
        errors (benign rows are never held out), and
      * the feasibility trade-off scored on permitted VALIDATION rows only.

    Feature space: the model's native space = ORIGINAL Phase 2 scaler. Every
    block entering this stage is gated by ``assert_gcae_block_scaler`` so a
    permitted-train-scaled block can never be scored by the frozen GCAE.
    """
    cfg = config or run.config
    block = run.partitions["permitted_val"]
    assert_threshold_block_safe(block, cfg, context="gcae_threshold_reselection")
    assert_gcae_block_scaler(
        run.scaler_bindings["phase2_original"], context="gcae_threshold_reselection"
    )
    _assert_gcae_feature_schema(detector, run)

    from ml.anomaly.threshold_selection import (
        CANDIDATE_PERCENTILES,
        evaluate_candidates,
        select_threshold,
    )
    from ml.classification.utils import derive_binary_labels

    scaler = load_validated_phase2_scaler(
        run, context="gcae_threshold_reselection"
    )  # the model's native scaler - never refitted
    X_val_native = scaler.transform(block.features_raw[run.feature_names])
    scores = detector.predict(X_val_native)
    val_errors = scores["reconstruction_error"].to_numpy()

    benign_mask = block.labels == cfg.benign_class
    benign_val_errors = val_errors[benign_mask]
    if benign_val_errors.size == 0:
        raise MembershipError("no benign validation rows for GCAE threshold percentiles")

    candidates = evaluate_candidates(
        benign_val_errors,
        derive_binary_labels(block.labels),
        val_errors,
        percentiles=CANDIDATE_PERCENTILES,
        split_name="permitted_validation",
    )
    selection = select_threshold(
        candidates,
        min_malicious_recall=cfg.min_anomaly_recall,
        max_false_positive_rate=cfg.max_anomaly_false_positive_rate,
    )
    selection["selected_on_split"] = "permitted_validation_only"
    selection["feature_space"] = FITTED_ON_ORIGINAL
    selection["heldout_classes_excluded_from_selection"] = sorted(cfg.heldout_classes())
    return selection


@dataclass
class GcaeHeldoutResult:
    """Held-out evaluation of the frozen GCAE."""

    threshold: float
    evaluation: Any  # ml.heldout.evaluate.HeldoutEvaluation
    scored_partition_rows: int
    scores: Any = None  # per-row DataFrame (benign + held-out), for the CSV

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threshold": float(self.threshold),
            "evaluation": self.evaluation.to_dict(),
            "scored_partition_rows": int(self.scored_partition_rows),
        }


def score_heldout_gcae(
    run: ExperimentalRun,
    detector: Any,  # frozen AnomalyDetector
    threshold: float,
    config: Optional[Phase15Config] = None,
) -> GcaeHeldoutResult:
    """Stage 6: score held-out + benign test rows with the frozen GCAE.

    All rows are transformed by the ORIGINAL Phase 2 scaler (the GCAE's native
    space). The threshold passed in is the phase-15 re-selected one.
    """
    cfg = config or run.config
    ho = run.partitions["heldout_test"]
    benign = run.partitions["benign_test"]
    assert_scoring_block_safe(ho, cfg, context="gcae_heldout_scoring")
    assert_scoring_block_safe(benign, cfg, context="gcae_heldout_scoring")
    assert_gcae_block_scaler(run.scaler_bindings["phase2_original"], context="gcae_heldout_scoring")
    _assert_gcae_feature_schema(detector, run)

    if len(ho) == 0:
        raise MembershipError("heldout_test partition is empty - nothing to evaluate")

    scaler = load_validated_phase2_scaler(run, context="gcae_heldout_scoring")
    slice_labels = np.concatenate([benign.labels, ho.labels])
    X_raw = pd.concat([benign.features_raw[run.feature_names], ho.features_raw[run.feature_names]], ignore_index=True)
    scores = detector.predict(scaler.transform(X_raw), threshold=float(threshold))
    flag = scores["is_anomalous"].to_numpy().astype(bool)

    evaluation = evaluate_heldout(
        slice_labels,
        flag,
        heldout_classes=cfg.heldout_classes(),
        benign_class_name=cfg.benign_class,
    )
    scores_frame = pd.DataFrame(
        {
            "row_position": np.arange(len(slice_labels)),
            "is_heldout": np.isin(
                slice_labels, np.array(sorted(cfg.heldout_set()), dtype=object)
            ),
            "reconstruction_error": scores["reconstruction_error"].to_numpy(dtype=float),
            "anomaly_score": scores["anomaly_score"].to_numpy(dtype=float),
            "percentile_score": scores["percentile_score"].to_numpy(dtype=float),
            "flagged_anomalous": flag,
        }
    )
    return GcaeHeldoutResult(
        threshold=float(threshold),
        evaluation=evaluation,
        scored_partition_rows=int(len(slice_labels)),
        scores=scores_frame,
    )


# --------------------------------------------------------------------------- #
# production-artifact control (Phase 3 frozen detector)
# --------------------------------------------------------------------------- #


def production_control(
    run: ExperimentalRun,
    phase3_detector: Any,  # frozen ThreatDetector
    config: Optional[Phase15Config] = None,
) -> Dict[str, Any]:
    """Stage 7: deleted-class production control.

    The frozen production Phase 3 detector (trained WITH all 34 classes,
    including the classes treated as unknown here) is scored on the same
    held-out test + benign test slice and in its native Phase 2 space. This is
    the 'known-working baseline that has seen these classes' comparison arm:
    it answers how much detection the deleted-class classifier loses relative
    to the production artifact that was allowed to train on the held-out rows.
    """
    cfg = config or run.config
    ho = run.partitions["heldout_test"]
    benign = run.partitions["benign_test"]
    assert_scoring_block_safe(ho, cfg, context="production_control_scoring")
    assert_scoring_block_safe(benign, cfg, context="production_control_scoring")
    validate_scaler_binding(
        run.scaler_bindings["phase2_original"], FITTED_ON_ORIGINAL, context="production_control"
    )

    if list(phase3_detector.feature_names) != run.feature_names:
        raise ScalerIdentityError(
            "frozen Phase 3 detector feature schema does not match the reproduced "
            "Phase 2 feature order"
        )

    scaler = load_validated_phase2_scaler(run, context="production_control")
    slice_labels = np.concatenate([benign.labels, ho.labels])
    X_raw = pd.concat([benign.features_raw[run.feature_names], ho.features_raw[run.feature_names]], ignore_index=True)
    predicted = phase3_detector.predict(scaler.transform(X_raw))
    flag = (predicted["predicted_binary_label"].to_numpy() == "MALICIOUS").astype(bool)

    evaluation = evaluate_heldout(
        slice_labels,
        flag,
        heldout_classes=cfg.heldout_classes(),
        benign_class_name=cfg.benign_class,
    )
    return {
        "arm": "deleted_class_production_control",
        "model": str(PHASE3_DEFAULT_MODEL_PATH),
        "feature_space": FITTED_ON_ORIGINAL,
        "threshold_used": float(phase3_detector.threshold),
        "evaluation": evaluation.to_dict(),
        "scored_partition_rows": int(len(slice_labels)),
    }


# --------------------------------------------------------------------------- #
# planning, gated execution, and CLI
# --------------------------------------------------------------------------- #


def build_execution_plan(
    config: Phase15Config,
    meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Pure planning: validate the config, enumerate steps and output paths.

    No dataset is read and nothing is fitted; this is the dry-run body.
    """
    problems = validate_config(config, meta=meta)
    paths = output_paths(config)
    for p in paths.values():
        try:
            check_output_path(p)
        except OutputPathError as exc:
            problems.append(f"output path conflict: {exc}")

    steps = [
        ("prepare", "reproduce Phase 2 split; build partitions; run row-membership assertions"),
        ("fit_classifier", "RF benign-vs-permitted-malicious on permitted TRAIN rows; scaler fit on permitted TRAIN rows only"),
        ("select_classifier_threshold", "threshold sweep on permitted VALIDATION rows only"),
        ("score_heldout_classifier", "frozen classifier+threshold on held-out test rows (unknowns) + benign test rows; metrics; NN near-duplicate screen"),
        ("gcae_threshold_reselection", "re-select frozen GCAE threshold on permitted VALIDATION rows only, in original Phase 2 space"),
        ("score_heldout_gcae", "frozen GCAE scored on the same held-out test slice in original Phase 2 space"),
        ("production_control", "frozen Phase 3 detector scored on the same held-out test slice (baseline that saw these classes)"),
        ("report", "write all phase15_* outputs via fresh_output_path"),
    ]
    return {
        "execution_gated": not config.execute,
        "problems": problems,
        "config": config.to_dict(),
        "steps": [{"stage": s, "action": a} for s, a in steps],
        "output_paths": {k: str(v) for k, v in paths.items()},
        "note": (
            "Phase 15 evaluates the frozen production artifacts (Phase 3 RF, "
            "Phase 4 GCAE) against attack classes deleted from the experiment's "
            "training/validation. The GCAE is scored in its native Phase 2 scaler "
            "space ONLY; the classifier control uses a fresh scaler fitted on "
            "permitted train rows ONLY. The two spaces are never mixed."
        ),
    }


def run_experiment(
    config: Phase15Config,
    csv_path: str | Path = DEFAULT_CSV_PATH,
    processed_dir: str | Path = "data/processed",
) -> Dict[str, Any]:
    """Full orchestration. REFUSES to run unless ``config.execute`` is True.

    Order (all guarded): prepare -> fit -> threshold -> held-out scoring ->
    GCAE threshold re-selection -> GCAE held-out scoring -> production control
    -> report.
    """
    if not config.execute:
        raise Phase15ExecutionBlocked(
            "run_experiment is execution-gated: set Phase15Config(execute=True) "
            "explicitly. Use `python -m ml.heldout.run_phase15` (dry-run) and "
            "obtain approval before running the experiment."
        )

    meta = load_phase2_metadata(processed_dir)
    problems = validate_config(config, meta=meta)
    if problems:
        raise Phase15Error(f"config validation failed: {problems}")

    # ---- stage 1: prepare ---------------------------------------------------
    rep = reproduce_split(load_raw_dataset(csv_path))
    # Hard gate: prove the reproduced split matches the shipped Phase 2 artifacts
    # BEFORE any fitting, threshold selection, inference or output creation.
    repro_report = assert_reproduction_verified(rep, artifact_dir=processed_dir)
    run = prepare(rep, config, processed_dir=processed_dir)

    # ---- stage 2-4: deleted-class classifier --------------------------------
    fitted = fit_classifier(run, config)
    selection = select_classifier_threshold(run, fitted, config)
    clf_result = score_heldout_classifier(run, fitted, float(selection["threshold"]), config)

    # ---- stage 5-6: frozen GCAE reuse ---------------------------------------
    from ml.anomaly.predict import load_detector as load_gcae

    gcae_detector = load_gcae(GCAE_DEFAULT_MODEL_PATH, GCAE_DEFAULT_METADATA_PATH)
    gcae_selection = gcae_reselect_threshold(run, gcae_detector, config)
    gcae_result = score_heldout_gcae(run, gcae_detector, float(gcae_selection["threshold"]), config)

    # ---- stage 7: production-artifact control -------------------------------
    from ml.classification.predict import load_detector as load_phase3

    phase3_detector = load_phase3(PHASE3_DEFAULT_MODEL_PATH, PHASE3_DEFAULT_METADATA_PATH)
    control = production_control(run, phase3_detector, config)

    # ---- stage 8: report -----------------------------------------------------
    paths = output_paths(config)
    provenance: Dict[str, Any] = {
        "phase": 15,
        "experiment_tag": config.experiment_tag,
        "config": config.to_dict(),
        "processed_dir": str(processed_dir),
        "phase2_reproduction_verification": repro_report,
        "phase2_scaler_identity_reports": list(run.scaler_identity_reports),
        "environment": collect_environment(),
        "scaler_coefficient_identity_note": (
            "Phase 2 scaler coefficient identity (mean_/scale_) is NOT verified: "
            "the shipped Phase 2 metadata records only scaler type, params and "
            "feature order. Reproduced-split verification does corroborate "
            "scaler.pkl against the saved X_*.parquet content."
        ),
    }
    results: Dict[str, Any] = {
        "phase": 15,
        "experiment_tag": config.experiment_tag,
        "config": config.to_dict(),
        "provenance": provenance,
        "partitions": {k: v.summary() for k, v in run.partitions.items()},
        "classifier": {
            "threshold": float(selection["threshold"]),
            "threshold_selection": selection,
            "heldout_evaluation": clf_result.to_dict(),
        },
        "gcae": {
            "threshold_reselection": gcae_selection,
            "heldout_evaluation": gcae_result.to_dict(),
        },
        "production_control": control,
    }
    write_json(fresh_output_path(paths["results_json"]), results)
    write_json(fresh_output_path(paths["metadata_json"]), provenance)
    write_json(
        fresh_output_path(paths["near_duplicate_summary_json"]),
        clf_result.near_duplicate_summary,
    )
    write_json(fresh_output_path(paths["gcae_threshold_json"]), gcae_selection)
    write_pickle(
        fresh_output_path(paths["classifier_pkl"]),
        fitted.trained,
    )
    write_pickle(
        fresh_output_path(paths["experiment_scaler_pkl"]),
        {
            "scaler": fitted.scaler,
            "imputer": fitted.imputer,
            "scaler_binding": fitted.binding.name,
            "scaler_fitted_on": fitted.binding.fitted_on,
            "imputer_fitted_on": FITTED_ON_PERMITTED,
            "feature_names": list(fitted.feature_names),
        },
    )
    write_scores_csv(
        fresh_output_path(paths["scores_csv"]),
        clf_result.scores,
        gcae_result.scores,
    )
    return results


def assert_reproduction_verified(
    rep: ReproducedSplits,
    artifact_dir: str | Path = "data/processed",
) -> Dict[str, Any]:
    """Prove the reproduced split matches the shipped Phase 2 artifacts.

    Called at the top of the execution path, before any partition, fit,
    threshold, inference or output step. A content mismatch would silently
    break the deleted-class guarantee (frozen models could then be scored on
    rows they trained on), so the experiment must stop instead.

    Returns the JSON-serializable verification report (fix M4) so the caller can
    persist the actual checks that were run alongside the results.
    """
    result = verify_reproduction(rep, artifact_dir=artifact_dir)
    if not result.ok:
        failed = [
            (f"{check.description}: {check.detail}" if getattr(check, "detail", None) else check.description)
            for check in result.checks
            if not check.passed
        ]
        raise Phase15Error(
            "Phase 15 aborted: the reproduced Phase 2 split does NOT match the "
            "shipped artifacts, so the deleted-class guarantee cannot be trusted. "
            f"Failed checks: {failed}"
        )
    return result.to_dict()


def collect_environment() -> Dict[str, Any]:
    """Record Python/platform plus versions of relevant runtime dependencies.

    Fix M4: the experiment metadata is only reproducible if the runtime stack is
    captured. Missing packages are recorded as ``None`` rather than raising, so
    metadata collection can never abort an otherwise valid run.
    """
    import platform
    from importlib import metadata as importlib_metadata

    dependencies: Dict[str, Optional[str]] = {}
    for name in (
        "numpy",
        "pandas",
        "scipy",
        "scikit-learn",
        "joblib",
        "pyarrow",
        "torch",
        "torch-geometric",
    ):
        try:
            dependencies[name] = importlib_metadata.version(name)
        except Exception:  # pragma: no cover - package simply not installed
            dependencies[name] = None
    return {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "dependencies": dependencies,
    }


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, default=lambda o: o.tolist() if isinstance(o, np.ndarray) else o), encoding="utf-8")


def write_pickle(path: Path, payload: Any) -> None:
    import pickle

    with open(path, "wb") as fh:
        pickle.dump(payload, fh)


def write_scores_csv(path: Path, *frames: Optional[pd.DataFrame]) -> None:
    """Persist per-row held-out scores (one column block per scoring arm).

    The classifier and GCAE arms score the exact same slice in the same order,
    so they are joined on ``row_position``. Empty/absent frames are skipped.

    Fix M3: columns present in more than one arm (e.g. ``is_heldout``) are kept
    once (from the first arm), so the merged CSV has exactly one ``is_heldout``
    column, and the output column order is deterministic:
    ``row_position``, ``label``, ``is_heldout``, then the remaining columns
    sorted alphabetically.
    """
    present = [f for f in frames if f is not None and not f.empty]
    if not present:
        raise Phase15Error("no per-row scores available to write")

    merged = present[0].copy()
    for frame in present[1:]:
        overlap = [c for c in frame.columns if c in merged.columns and c != "row_position"]
        merged = merged.merge(frame.drop(columns=overlap), on="row_position", how="outer")

    cols = list(merged.columns)
    ordered = [c for c in ("row_position", "label", "is_heldout") if c in cols]
    ordered += sorted(c for c in cols if c not in ordered)
    merged = merged[ordered].sort_values("row_position").reset_index(drop=True)
    merged.to_csv(path, index=False)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI: dry-run by default; run only with --execute."""
    args = list(argv if argv is not None else sys.argv[1:])
    execute = "--execute" in args
    tag = "sanity" if "--sanity" in args else "primary"
    config = Phase15Config(experiment_tag=tag, execute=execute)

    meta = load_phase2_metadata()
    plan = build_execution_plan(config, meta=meta)

    print(f"[phase15] plan for experiment_tag={tag} (execute={execute})")
    print(json.dumps(plan, indent=2))
    if plan["problems"]:
        print("[phase15] CONFIG PROBLEMS FOUND:", file=sys.stderr)
        for p in plan["problems"]:
            print(f"  - {p}", file=sys.stderr)
        return 1
    if not execute:
        print("[phase15] dry-run complete - experiment NOT executed. Run with --execute after approval.")
        return 0

    print("[phase15] executing experiment...", flush=True)
    run_experiment(config)
    print(f"[phase15] complete - results in {output_paths(config)['results_json']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())