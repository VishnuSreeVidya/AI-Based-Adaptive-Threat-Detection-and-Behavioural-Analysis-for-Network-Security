"""Focused tests for ml/heldout/split.py (leakage-safe split verification).

Synthetic fixtures are used wherever practical so the tests are fast and
self-contained; one integration test reproduces and verifies the REAL Phase 2
split against the shipped artifacts and is skipped automatically when the raw
dataset or artifacts are absent.
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ml.heldout.split import (
    DEFAULT_RANDOM_STATE,
    ROW_IDENTITY_NOTE,
    ReproducedSplits,
    build_audit_payload,
    reproduce_split,
    verify_reproduction,
)

SPLITS = ("train", "val", "test")


def _label_distribution(n: int) -> np.ndarray:
    labels = np.array(["benign", "attack_a", "attack_b"])
    return labels[np.arange(n) % len(labels)]


def _make_fixture() -> pd.DataFrame:
    """Small dataset: 3 features (+1 constant feature), 3 labels, exact
    duplicates, a NaN and an Inf to exercise deterministic imputation."""
    rng = np.random.default_rng(7)
    n = 200
    df = pd.DataFrame(
        {
            "f1": rng.integers(0, 10, n).astype(float),
            "f2": rng.normal(size=n),
            "f3": rng.uniform(size=n),
            "const_feat": np.zeros(n, dtype=int),
            "label": _label_distribution(n),
        }
    )
    # Injected exact duplicates spanning different positions.
    df = pd.concat([df, df.iloc[:25], df.iloc[40:55]], ignore_index=True)
    # Deterministic NaN / Inf so imputation is exercised, not a no-op.
    df.loc[5, "f2"] = np.nan
    df.loc[12, "f3"] = np.inf
    return df


def _reference_split(raw_df, random_state=DEFAULT_RANDOM_STATE):
    """Standalone re-implementation of the Phase 2 split (numeric-only) used to
    cross-check reproduce_split independently."""
    dup = int(raw_df.duplicated().sum())
    deduped = raw_df.drop_duplicates().reset_index(drop=True)
    X = deduped.drop(columns=["label"])
    X = X.drop(columns=[c for c in X.columns if X[c].nunique(dropna=False) <= 1])
    X = X.replace([np.inf, -np.inf], np.nan)
    y = deduped["label"]
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=random_state, stratify=y
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=random_state, stratify=y_temp
    )
    out = {}
    for name, Xs, ys in (
        ("train", X_train, y_train),
        ("val", X_val, y_val),
        ("test", X_test, y_test),
    ):
        out[name] = (np.asarray(Xs.index.to_numpy(), dtype=np.int64), np.asarray(ys, dtype=object))
    return dup, len(deduped), out


def _write_artifacts(tmp_path: Path, rep: ReproducedSplits, scaler: StandardScaler) -> Path:
    proc = Path(tmp_path)
    meta = {
        "random_seed": rep.random_state,
        "stratified": rep.stratified,
        "duplicate_rows_dropped": rep.duplicate_rows_dropped,
        "after_drop_duplicates_shape": [rep.post_dedup_rows, rep.feature_count_before_preprocessing],
        "feature_names": rep.feature_names,
        "removed_features": rep.removed_features,
        "target_column": "label",
    }
    for split in SPLITS:
        meta[f"{split}_shape"] = [len(rep.labels[split]), len(rep.feature_names)]
        meta[f"{split}_class_distribution"] = {
            str(k): int(v) for k, v in zip(*np.unique(rep.labels[split], return_counts=True))
        }
    (proc / "preprocessing_metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    with open(proc / "scaler.pkl", "wb") as f:
        pickle.dump(scaler, f)
    for split in SPLITS:
        pd.DataFrame({"label": list(rep.labels[split])}).to_parquet(proc / f"y_{split}.parquet")
        feats = scaler.transform(rep.features_raw[split][rep.feature_names].to_numpy(np.float64))
        pd.DataFrame(feats, columns=rep.feature_names).to_parquet(proc / f"X_{split}.parquet")
    return proc


# --------------------------------------------------------------------------- #
# reproduction
# --------------------------------------------------------------------------- #


def test_reproduction_is_deterministic_and_ids_are_stable():
    df = _make_fixture()
    r1 = reproduce_split(df)
    r2 = reproduce_split(df)
    for split in SPLITS:
        np.testing.assert_array_equal(r1.row_ids[split], r2.row_ids[split])
        np.testing.assert_array_equal(r1.labels[split], r2.labels[split])
        pd.testing.assert_frame_equal(r1.features_raw[split], r2.features_raw[split])
    assert r1.split_rows() == r1.post_dedup_rows
    assert r1.duplicate_rows_dropped > 0


def test_row_ids_are_disjoint_and_complete_post_dedup():
    rep = reproduce_split(_make_fixture())
    all_ids = np.concatenate([rep.row_ids[s] for s in SPLITS])
    np.testing.assert_array_equal(np.sort(all_ids), np.arange(rep.post_dedup_rows, dtype=np.int64))
    for split in SPLITS:
        assert rep.row_ids[split].dtype == np.int64


def test_reproduction_matches_independent_reference():
    df = _make_fixture()
    rep = reproduce_split(df)
    ref_dup, ref_rows, ref = _reference_split(df)
    assert rep.duplicate_rows_dropped == ref_dup
    assert rep.post_dedup_rows == ref_rows
    for split in SPLITS:
        np.testing.assert_array_equal(rep.row_ids[split], ref[split][0])
        np.testing.assert_array_equal(rep.labels[split], ref[split][1])


def test_reproduction_without_duplicates_is_trivially_complete():
    rng = np.random.default_rng(3)
    df = pd.DataFrame(
        {
            "a": rng.normal(size=120),
            "label": np.array(["benign", "att", "other"])[np.arange(120) % 3],
        }
    )
    rep = reproduce_split(df)
    assert rep.duplicate_rows_dropped == 0
    np.testing.assert_array_equal(
        np.sort(np.concatenate([rep.row_ids[s] for s in SPLITS])),
        np.arange(120),
    )


# --------------------------------------------------------------------------- #
# verification against artifacts
# --------------------------------------------------------------------------- #


def test_verification_passes_on_consistent_artifacts(tmp_path):
    rep = reproduce_split(_make_fixture())
    scaler = StandardScaler().fit(rep.features_raw["train"][rep.feature_names].to_numpy(np.float64))
    proc = _write_artifacts(tmp_path, rep, scaler)
    result = verify_reproduction(rep, artifact_dir=proc)
    assert result.ok, [c.to_dict() for c in result.checks]
    for split in SPLITS:
        assert result.to_dict()["checks"]


def test_verification_detects_label_tampering(tmp_path):
    rep = reproduce_split(_make_fixture())
    scaler = StandardScaler().fit(rep.features_raw["train"][rep.feature_names].to_numpy(np.float64))
    proc = _write_artifacts(tmp_path, rep, scaler)
    # Tamper: change a label VALUE (mutates the multiset + per-label counts).
    val_labels = rep.labels["val"]
    i = int(np.argmax(val_labels == "benign"))
    tampered = list(val_labels)
    tampered[i] = "attack_a"  # one "benign" becomes an attack -> counts change
    pd.DataFrame({"label": tampered}).to_parquet(proc / "y_val.parquet")

    result = verify_reproduction(rep, artifact_dir=proc)
    assert not result.ok
    failed = [c.description for c in result.checks if not c.passed]
    assert any("label multiset" in d for d in failed)


def test_verification_detects_feature_tampering(tmp_path):
    rep = reproduce_split(_make_fixture())
    scaler = StandardScaler().fit(rep.features_raw["train"][rep.feature_names].to_numpy(np.float64))
    proc = _write_artifacts(tmp_path, rep, scaler)
    # Tamper: perturb one value in the saved test features.
    tampered = scaler.transform(rep.features_raw["test"][rep.feature_names].to_numpy(np.float64))
    tampered[0, 0] += 0.5
    pd.DataFrame(tampered, columns=rep.feature_names).to_parquet(proc / "X_test.parquet")

    result = verify_reproduction(rep, artifact_dir=proc)
    assert not result.ok
    failed = [c.description for c in result.checks if not c.passed]
    assert any("scaled-feature multiset" in d for d in failed)


def test_verification_reports_missing_artifact(tmp_path):
    rep = reproduce_split(_make_fixture())
    result = verify_reproduction(rep, artifact_dir=tmp_path)  # no files at all
    assert not result.ok
    assert any(c.passed is False for c in result.checks)


def test_audit_payload_documents_row_identity_limitation(tmp_path):
    rep = reproduce_split(_make_fixture())
    # Empty artifact dir => every verification check records FAIL; payload must
    # still be well-formed and must document the row-identity limitation.
    result = verify_reproduction(rep, artifact_dir=tmp_path)
    assert not result.ok
    payload = build_audit_payload(rep, result)
    assert payload["row_identity_note"] == ROW_IDENTITY_NOTE
    assert payload["reproduced"]["per_split_rows"] == {s: len(rep.labels[s]) for s in SPLITS}


# --------------------------------------------------------------------------- #
# real-data integration (guarded; reproduces the shipped Phase 2 split)
# --------------------------------------------------------------------------- #

_CSV = Path("IoT_Intrusion.csv")
_ART = Path("data/processed")

requires_real_artifacts = pytest.mark.skipif(
    not (_CSV.exists() and (_ART / "preprocessing_metadata.json").exists() and (_ART / "scaler.pkl").exists()),
    reason="raw dataset or Phase 2 artifacts missing",
)


@requires_real_artifacts
def test_real_split_membership_matches_shipped_artifacts():
    """Reproduce the real Phase 2 split and verify it against metadata and the
    saved parquet splits. Fails loudly if membership cannot be proven."""
    rep = reproduce_split(pd.read_csv(_CSV))
    result = verify_reproduction(rep, artifact_dir=_ART)
    failed = [c.to_dict() for c in result.checks if not c.passed]
    assert result.ok, f"split membership could not be verified: {failed}"
    assert rep.random_state == DEFAULT_RANDOM_STATE
    assert rep.post_dedup_rows == 983019
    assert rep.duplicate_rows_dropped == 65556