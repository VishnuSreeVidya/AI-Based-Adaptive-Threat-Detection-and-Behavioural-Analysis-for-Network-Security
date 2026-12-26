"""Leakage-safe reproduction and verification of the Phase 2 split membership.

Purpose
-------
Reproduce the Phase 2 train/validation/test split deterministically and verify
that the reproduction matches the shipped artifacts exactly:

* ``data/processed/preprocessing_metadata.json`` (shapes, per-label counts,
  seed, duplicate count, feature names),
* ``data/processed/y_{train,val,test}.parquet`` (labels),
* ``data/processed/X_{train,val,test}.parquet`` (scaled features),
* ``data/processed/scaler.pkl`` (the train-fitted StandardScaler).

This module is the grounding step for the held-out attack-class experiment:
only after the split is provably reproducible can we later exclude held-out
labels from training / validation / preprocessing fitting in a leakage-safe way.

Row identity and the saved artifacts
------------------------------------
Phase 2 writes splits with ``to_parquet(index=False)``
(``ml/preprocessing/preprocess.py:88-93``), so the original DataFrame index is
NOT recoverable from the saved parquet files. We therefore use a deterministic
**post-dedup row identifier**: the integer position in the de-duplicated frame
(``df.drop_duplicates().reset_index(drop=True)``). ``drop_duplicates`` keeps
first occurrences in original CSV order, so position ``0..N-1`` is stable and
reproducible.

Because row identity was not preserved, membership between the reproduction and
the saved artifacts is verified by CONTENT, never by index:

* label multiset equality per split, cross-checked against the per-label counts
  recorded in the metadata;
* scaled-feature multiset equality per split, obtained by transforming the
  reproduced (imputed) raw rows with the SAVED scaler and comparing, row by row
  as a multiset, against the saved ``X_*.parquet``.

If any check fails the result is ``ok == False`` and the failing check is
reported - the module never claims the split is proven unless every check
passes.

Nothing here trains a model, selects a threshold or scores data. It also never
writes to, or overwrites, any existing artifact.
"""

from __future__ import annotations

import json
import pickle
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

DEFAULT_CSV_PATH = "IoT_Intrusion.csv"
DEFAULT_ARTIFACT_DIR = Path("data/processed")
DEFAULT_RANDOM_STATE = 42
TARGET_COLUMN = "label"
#: New output file for the audit result (never overwrites a production file).
DEFAULT_OUT_PATH = Path("data/processed/phase15_split_membership.json")

ROW_IDENTITY_NOTE = (
    "Saved splits were written with to_parquet(index=False); the original row "
    "identity is not recoverable from X_*.parquet. Membership is verified by "
    "content (label multiset + scaled-feature multiset), never by index."
)

_SPLITS = ("train", "val", "test")


@dataclass
class ReproducedSplits:
    """Deterministic reproduction of the Phase 2 split, in split order."""

    row_ids: Dict[str, np.ndarray] = field(default_factory=dict)
    """split -> post-dedup row identifiers (int64 array, stable, in split order)."""

    labels: Dict[str, np.ndarray] = field(default_factory=dict)
    """split -> label strings (object array, in split order)."""

    features_raw: Dict[str, pd.DataFrame] = field(default_factory=dict)
    """split -> imputed RAW (pre-scaling) features; train medians applied."""

    features_raw_pre_impute: Dict[str, pd.DataFrame] = field(default_factory=dict)
    """split -> RAW (pre-scaling, pre-imputation) features with NaN where the
    source had NaN/Inf. These are the values *before* the full-train median
    imputation, so a downstream consumer can refit imputation on its own rows
    (e.g. the Phase 15 experiment fits medians on permitted training rows only).
    Phase 2 semantics are unchanged: ``features_raw`` still holds the Phase 2
    train-median-imputed frames."""

    feature_names: List[str] = field(default_factory=list)
    feature_count_before_preprocessing: int = 0
    duplicate_rows_dropped: int = 0
    post_dedup_rows: int = 0
    removed_features: List[str] = field(default_factory=list)
    random_state: int = DEFAULT_RANDOM_STATE
    stratified: bool = True

    def split_rows(self) -> int:
        return sum(len(self.labels[s]) for s in _SPLITS)


@dataclass
class CheckRecord:
    description: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"description": self.description, "passed": self.passed, "detail": self.detail}


@dataclass
class VerificationResult:
    checks: List[CheckRecord] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.passed for c in self.checks)

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": bool(self.ok), "checks": [c.to_dict() for c in self.checks]}


# --------------------------------------------------------------------------- #
# reproduction
# --------------------------------------------------------------------------- #


def load_raw_dataset(csv_path: str | Path = DEFAULT_CSV_PATH) -> pd.DataFrame:
    """Load the original dataset read-only (never modified)."""
    return pd.read_csv(str(csv_path))


def reproduce_split(
    df: pd.DataFrame,
    random_state: int = DEFAULT_RANDOM_STATE,
    target: str = TARGET_COLUMN,
) -> ReproducedSplits:
    """Replicate the Phase 2 split procedure exactly.

    Mirrors ``ml/preprocessing/preprocess.py::preprocess_dataset`` up to and
    including the split + train-median imputation: duplicate removal, target
    drop, (one-hot if categorical inputs existed), zero-variance column
    removal, Inf -> NaN, stratified ``train_test_split`` with the same two
    calls and random state, then imputation with train medians. No scaling is
    fitted here - feature comparison uses the SAVED scaler downstream.
    """
    if target not in df.columns:
        raise ValueError(f"target column {target!r} not found in dataset")

    dup_count = int(df.duplicated().sum())
    deduped = df.drop_duplicates().reset_index(drop=True)

    y = deduped[target].copy()
    X = deduped.drop(columns=[target])

    num_cols = X.select_dtypes(include=[np.number]).columns.tolist()
    cat_cols = X.select_dtypes(include=["object", "string", "category"]).columns.tolist()

    if cat_cols:
        X_cat = pd.get_dummies(X[cat_cols], prefix_sep="_", dtype=int)
        X_num = X[num_cols].copy() if num_cols else pd.DataFrame(index=X.index)
        X = pd.concat([X_num, X_cat], axis=1)
    else:
        X_num = X.copy()
        X = X_num

    # Zero-variance detection uses full-data cardinality only; it derives no
    # fitted numeric transformation (same semantics as Phase 2).
    variance = X[num_cols].nunique(dropna=False) if num_cols else pd.Series(dtype=int)
    constant_cols = [c for c in num_cols if variance.get(c, 0) <= 1]
    X = X.drop(columns=constant_cols)

    X = X.replace([np.inf, -np.inf], np.nan)

    classes = y.unique().tolist()
    stratify = y if len(classes) > 1 and min(y.value_counts()) >= 2 else None
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=random_state, stratify=stratify
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.5,
        random_state=random_state,
        stratify=y_temp if stratify is not None else None,
    )

    # Impute with TRAIN medians only (identical to Phase 2).
    impute_values = X_train.median(numeric_only=True)
    blocks: Dict[str, Tuple[np.ndarray, np.ndarray, pd.DataFrame, pd.DataFrame]] = {}
    for name, Xs, ys in (
        ("train", X_train, y_train),
        ("val", X_val, y_val),
        ("test", X_test, y_test),
    ):
        imputed = Xs.fillna(impute_values)
        blocks[name] = (
            np.asarray(Xs.index.to_numpy(), dtype=np.int64),
            np.asarray(ys.astype(str).to_numpy(), dtype=object),
            imputed.reset_index(drop=True).astype(np.float64),
            Xs.reset_index(drop=True).astype(np.float64),
        )

    return ReproducedSplits(
        row_ids={s: blocks[s][0] for s in _SPLITS},
        labels={s: blocks[s][1] for s in _SPLITS},
        features_raw={s: blocks[s][2] for s in _SPLITS},
        features_raw_pre_impute={s: blocks[s][3] for s in _SPLITS},
        feature_names=list(X.columns),
        feature_count_before_preprocessing=int(len(num_cols) + len(cat_cols)),
        duplicate_rows_dropped=dup_count,
        post_dedup_rows=int(len(deduped)),
        removed_features=list(constant_cols),
        random_state=int(random_state),
        stratified=bool(stratify is not None),
    )


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #


def _multiset_equal_1d(a: np.ndarray, b: np.ndarray) -> bool:
    a = np.asarray(a, dtype=object).reshape(-1)
    b = np.asarray(b, dtype=object).reshape(-1)
    if a.shape != b.shape:
        return False
    return bool(np.array_equal(np.sort(a), np.sort(b)))


def _multiset_equal_rows(a: np.ndarray, b: np.ndarray) -> bool:
    a = np.asarray(a, dtype=np.float64)
    b = np.asarray(b, dtype=np.float64)
    if a.shape != b.shape:
        return False
    if a.size == 0:
        return True
    order_a = np.lexsort(tuple(a[:, i] for i in range(a.shape[1] - 1, -1, -1)))
    order_b = np.lexsort(tuple(b[:, i] for i in range(b.shape[1] - 1, -1, -1)))
    return bool(np.array_equal(a[order_a], b[order_b]))


def verify_reproduction(
    rep: ReproducedSplits,
    artifact_dir: str | Path = DEFAULT_ARTIFACT_DIR,
    metadata_path: Optional[str | Path] = None,
    scaler_path: Optional[str | Path] = None,
) -> VerificationResult:
    """Verify the reproduction against the saved Phase 2 artifacts and metadata.

    Every check is recorded individually; the result is ``ok == False`` if any
    check fails, so membership is never claimed as proven unless every check
    passes.
    """
    artifact_dir = Path(artifact_dir)
    metadata_path = Path(metadata_path) if metadata_path else artifact_dir / "preprocessing_metadata.json"
    scaler_path = Path(scaler_path) if scaler_path else artifact_dir / "scaler.pkl"

    checks: List[CheckRecord] = []
    add = lambda desc, passed, detail="": checks.append(CheckRecord(desc, bool(passed), detail))

    if not metadata_path.exists():
        add("metadata file present", False, f"missing: {metadata_path}")
        return VerificationResult(checks=checks)

    meta = json.loads(metadata_path.read_text(encoding="utf-8"))

    # --- procedure identity vs metadata -------------------------------------
    add(
        "reproduction seed matches metadata random_seed",
        rep.random_state == meta.get("random_seed"),
        f"reproduced={rep.random_state} metadata={meta.get('random_seed')}",
    )
    add(
        "reproduction stratification matches metadata",
        rep.stratified == bool(meta.get("stratified")),
        f"reproduced={rep.stratified} metadata={meta.get('stratified')}",
    )
    add(
        "duplicate-row count matches metadata",
        rep.duplicate_rows_dropped == meta.get("duplicate_rows_dropped"),
        f"reproduced={rep.duplicate_rows_dropped} metadata={meta.get('duplicate_rows_dropped')}",
    )
    add(
        "post-dedup row count matches metadata",
        rep.post_dedup_rows == meta.get("after_drop_duplicates_shape", [None])[0],
        f"reproduced={rep.post_dedup_rows} metadata={meta.get('after_drop_duplicates_shape')}",
    )
    add(
        "feature schema matches metadata feature_names",
        rep.feature_names == meta.get("feature_names"),
        f"reproduced={len(rep.feature_names)} metadata={len(meta.get('feature_names', []))}",
    )
    add(
        "removed zero-variance features match metadata",
        rep.removed_features == meta.get("removed_features"),
        f"reproduced={rep.removed_features} metadata={meta.get('removed_features')}",
    )

    # --- shapes vs metadata -------------------------------------------------
    for split in _SPLITS:
        expected_rows = meta.get(f"{split}_shape", [None])[0]
        add(
            f"{split} row count matches metadata",
            len(rep.labels[split]) == expected_rows,
            f"reproduced={len(rep.labels[split])} metadata={expected_rows}",
        )

    # --- stable post-dedup row identifiers: disjoint and complete -----------
    all_ids = np.concatenate([rep.row_ids[s] for s in _SPLITS]) if rep.split_rows() else np.empty(0, dtype=np.int64)
    add(
        "post-dedup row ids are disjoint and complete",
        bool(np.array_equal(np.sort(all_ids), np.arange(rep.post_dedup_rows, dtype=np.int64))),
        f"reproduced ids={len(all_ids)} post-dedup rows={rep.post_dedup_rows}",
    )

    # --- label multiset vs saved y parquet ----------------------------------
    for split in _SPLITS:
        y_path = artifact_dir / f"y_{split}.parquet"
        if not y_path.exists():
            add(f"y_{split}.parquet present", False, f"missing: {y_path}")
            continue
        saved = np.asarray(pd.read_parquet(y_path)["label"].astype(str).to_numpy(), dtype=object)
        add(
            f"{split} label multiset matches y_{split}.parquet",
            _multiset_equal_1d(rep.labels[split], saved),
            f"reproduced={len(rep.labels[split])} saved={len(saved)}",
        )

    # --- per-label counts vs metadata class distributions -------------------
    for split in _SPLITS:
        rep_counts = Counter(map(str, rep.labels[split].tolist()))
        meta_counts = meta.get(f"{split}_class_distribution", {})
        add(
            f"{split} per-label counts match metadata",
            rep_counts == {str(k): int(v) for k, v in meta_counts.items()},
            f"reproduced={len(rep_counts)} labels metadata={len(meta_counts)}",
        )

    # --- scaled-feature multiset vs saved X parquet (using the SAVED scaler) -
    if not scaler_path.exists():
        add("scaler.pkl present", False, f"missing: {scaler_path}")
        return VerificationResult(checks=checks)

    try:
        scaler = pickle.loads(Path(scaler_path).read_bytes())
    except Exception as exc:  # pragma: no cover - corrupt artifact
        add("scaler.pkl loads", False, str(exc))
        return VerificationResult(checks=checks)

    for split in _SPLITS:
        x_path = artifact_dir / f"X_{split}.parquet"
        if not x_path.exists():
            add(f"X_{split}.parquet present", False, f"missing: {x_path}")
            continue
        saved = pd.read_parquet(x_path).astype(np.float64).to_numpy()
        reproduced = scaler.transform(rep.features_raw[split][rep.feature_names].to_numpy(np.float64))
        add(
            f"{split} scaled-feature multiset matches X_{split}.parquet",
            _multiset_equal_rows(reproduced, saved),
            f"reproduced_rows={reproduced.shape[0]} saved_rows={saved.shape[0]} cols={saved.shape[1]}",
        )

    return VerificationResult(checks=checks)


# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #


def build_audit_payload(rep: ReproducedSplits, result: VerificationResult) -> Dict[str, Any]:
    return {
        "purpose": (
            "Leakage-safe reproduction and content verification of the Phase 2 "
            "train/val/test split (grounding step for the held-out experiment)."
        ),
        "row_identity_note": ROW_IDENTITY_NOTE,
        "random_state": rep.random_state,
        "stratified": rep.stratified,
        "reproduced": {
            "post_dedup_rows": rep.post_dedup_rows,
            "duplicate_rows_dropped": rep.duplicate_rows_dropped,
            "feature_count_before_preprocessing": rep.feature_count_before_preprocessing,
            "feature_count": len(rep.feature_names),
            "removed_features": rep.removed_features,
            "per_split_rows": {s: int(len(rep.labels[s])) for s in _SPLITS},
            "per_split_label_counts": {
                s: {str(k): int(v) for k, v in sorted(Counter(map(str, rep.labels[s].tolist())).items())}
                for s in _SPLITS
            },
        },
        "verification": result.to_dict(),
    }


def main(
    csv_path: str | Path = DEFAULT_CSV_PATH,
    artifact_dir: str | Path = DEFAULT_ARTIFACT_DIR,
    out_path: str | Path = DEFAULT_OUT_PATH,
) -> int:
    """Reproduce the split from the raw CSV, verify against saved artifacts, write the audit."""
    rep = reproduce_split(load_raw_dataset(csv_path))
    result = verify_reproduction(rep, artifact_dir=artifact_dir)
    payload = build_audit_payload(rep, result)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    print(f"[heldout.split] post-dedup rows={rep.post_dedup_rows} "
          f"duplicates dropped={rep.duplicate_rows_dropped}")
    print(f"[heldout.split] per-split rows="
          f"{ {s: int(len(rep.labels[s])) for s in _SPLITS} }")
    for check in result.checks:
        print(f"  [{'PASS' if check.passed else 'FAIL'}] {check.description}"
              + (f"  ({check.detail})" if check.detail else ""))
    print(f"[heldout.split] verdict={'PROVEN-CONSISTENT' if result.ok else 'MISMATCH-DETECTED'}")
    print(ROW_IDENTITY_NOTE)
    print(f"[heldout.split] audit written -> {out}")
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())