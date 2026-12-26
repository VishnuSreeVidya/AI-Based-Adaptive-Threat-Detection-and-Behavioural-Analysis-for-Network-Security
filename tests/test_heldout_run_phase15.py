"""Focused tests for ml/heldout/run_phase15.py (runner scaffold).

Covered (requirement 10): runner configuration, held-out label exclusions,
row-membership guards, GCAE/classifier scaler-identity guards, output-path
safety, and the execution gate. NO model is trained and the experiment is
never executed here - the heavy stage functions are only exercised through
their guard entries, never called to completion.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

import ml.heldout.run_phase15 as r15
from ml.heldout.run_phase15 import (
    FITTED_ON_ORIGINAL,
    FITTED_ON_PERMITTED,
    Partition,
    Phase15Config,
    Phase15ExecutionBlocked,
    MembershipError,
    OutputPathError,
    ScalerBinding,
    ScalerIdentityError,
    assert_fit_block_safe,
    assert_gcae_block_scaler,
    assert_partition_relationships,
    assert_threshold_block_safe,
    build_execution_plan,
    build_partitions,
    check_output_path,
    fresh_output_path,
    output_paths,
    prepare,
    run_experiment,
    validate_config,
    validate_scaler_binding,
)
from ml.heldout.split import ReproducedSplits
from ml.classification.utils import load_phase2_metadata

COLS = ["f1", "f2", "f3"]


def _config(**overrides) -> Phase15Config:
    defaults = dict(experiment_tag="primary", primary_heldout_classes=("held_x",))
    defaults.update(overrides)
    return Phase15Config(**defaults)


def _make_rep() -> ReproducedSplits:
    """Synthetic splits: benign + one permitted attack + one held-out class."""
    rng = np.random.default_rng(0)

    def feat(n: int) -> pd.DataFrame:
        return pd.DataFrame(rng.normal(size=(n, 3)), columns=COLS)

    train_labels = np.array(["BenignTraffic"] * 20 + ["att_a"] * 20 + ["held_x"] * 20, dtype=object)
    val_labels = np.array(["BenignTraffic"] * 8 + ["att_a"] * 8 + ["held_x"] * 8, dtype=object)
    test_labels = np.array(["BenignTraffic"] * 10 + ["att_a"] * 8 + ["held_x"] * 6, dtype=object)

    f_train, f_val, f_test = feat(60), feat(24), feat(24)
    return ReproducedSplits(
        row_ids={
            "train": np.arange(60, dtype=np.int64),
            "val": np.arange(60, 84, dtype=np.int64),
            "test": np.arange(84, 108, dtype=np.int64),
        },
        labels={"train": train_labels, "val": val_labels, "test": test_labels},
        features_raw={"train": f_train, "val": f_val, "test": f_test},
        features_raw_pre_impute={"train": f_train.copy(), "val": f_val.copy(), "test": f_test.copy()},
        feature_names=list(COLS),
        post_dedup_rows=108,
        duplicate_rows_dropped=0,
        feature_count_before_preprocessing=3,
        removed_features=[],
        random_state=42,
        stratified=True,
    )


# --------------------------------------------------------------------------- #
# configuration
# --------------------------------------------------------------------------- #


def test_default_heldout_classes_exist_in_dataset_metadata():
    meta = load_phase2_metadata()
    known = set(meta["class_distribution"].keys())
    for cls in r15.PRIMARY_HELDOUT_CLASSES + r15.SANITY_HELDOUT_CLASSES:
        assert cls in known, f"configured held-out class {cls!r} missing from dataset"
    assert "BenignTraffic" not in set(r15.PRIMARY_HELDOUT_CLASSES + r15.SANITY_HELDOUT_CLASSES)


def test_validate_config_accepts_defaults_and_rejects_unknown_class():
    meta = load_phase2_metadata()
    cfg = Phase15Config(experiment_tag="primary")
    assert validate_config(cfg, meta=meta) == []

    bad = Phase15Config(experiment_tag="primary", primary_heldout_classes=("NotARealClass",))
    problems = validate_config(bad, meta=meta)
    assert any("not found" in p for p in problems)


def test_validate_config_rejects_benign_in_heldout():
    cfg = _config(primary_heldout_classes=("BenignTraffic",))
    assert any("benign class" in p for p in validate_config(cfg))


def test_heldout_selection_by_experiment_tag():
    primary = Phase15Config(experiment_tag="primary")
    sanity = Phase15Config(experiment_tag="sanity")
    assert set(primary.heldout_classes()) == set(r15.PRIMARY_HELDOUT_CLASSES)
    assert set(sanity.heldout_classes()) == set(r15.SANITY_HELDOUT_CLASSES)
    with pytest.raises(r15.Phase15Error):
        Phase15Config(experiment_tag="nonsense").heldout_classes()


# --------------------------------------------------------------------------- #
# held-out label exclusions + row partitions
# --------------------------------------------------------------------------- #


def test_build_partitions_excludes_heldout_from_train_val():
    rep = _make_rep()
    cfg = _config()
    parts = build_partitions(rep, cfg)

    assert parts["permitted_train"].source_split == "train"
    assert parts["permitted_val"].source_split == "val"
    for name in ("permitted_train", "permitted_val", "permitted_test", "benign_test"):
        present = set(map(str, parts[name].labels.tolist()))
        assert "held_x" not in present, f"{name} leaked held-out rows"

    # Held-out rows appear ONLY in heldout_test.
    only = set(map(str, parts["heldout_test"].labels.tolist()))
    assert "held_x" in only
    assert len([l for l in only if l != "held_x"]) == 0

    # benign test rows are a subset of permitted test rows.
    assert set(map(int, parts["benign_test"].row_ids.tolist())).issubset(
        set(map(int, parts["permitted_test"].row_ids.tolist()))
    )

    # Size bookkeeping for the synthetic rep.
    assert len(parts["permitted_train"]) == 40
    assert len(parts["permitted_val"]) == 16
    assert len(parts["heldout_test"]) == 6
    assert len(parts["benign_test"]) == 10


def test_fit_and_threshold_guards_catch_heldout_rows():
    cfg = _config()
    rep = _make_rep()

    # A train partition contaminated with a held-out class must be rejected.
    contaminated = Partition(
        name="permitted_train",
        source_split="train",
        row_ids=np.array([0, 1]),
        labels=np.array(["held_x", "att_a"], dtype=object),
        features_raw=rep.features_raw["train"].iloc[:2].reset_index(drop=True),
    )
    with pytest.raises(MembershipError):
        assert_fit_block_safe(contaminated, cfg, context="test")

    # Threshold block must be from validation and contain no held-out rows.
    bad_source = Partition(
        name="permitted_val", source_split="train", row_ids=np.array([0]),
        labels=np.array(["att_a"], dtype=object),
        features_raw=rep.features_raw["train"].iloc[:1].reset_index(drop=True),
    )
    with pytest.raises(MembershipError):
        assert_threshold_block_safe(bad_source, cfg, context="test")


def test_partition_relationships_reject_shared_row_ids():
    cfg = _config()
    rep = _make_rep()
    parts = build_partitions(rep, cfg)

    # Force a train and a val partition to share a row id (impossible in reality).
    parts = dict(parts)
    shared = parts["permitted_val"].row_ids.copy()
    shared[0] = parts["permitted_train"].row_ids[0]
    parts["permitted_val"] = Partition(
        name="permitted_val", source_split="val", row_ids=shared,
        labels=parts["permitted_val"].labels,
        features_raw=parts["permitted_val"].features_raw,
    )
    with pytest.raises(MembershipError, match="not unique across train/val/test"):
        assert_partition_relationships(parts, cfg)


def test_partition_relationships_reject_vacuous_heldout():
    cfg = _config()
    rep = _make_rep()
    parts = dict(build_partitions(rep, cfg))
    # Wipe all held-out rows out of heldout_test -> experiment is vacuous.
    # Use the held-out rows' own ids (102..107) so uniqueness still holds and
    # the vacuous-holdout guard is the one that fires.
    parts["heldout_test"] = Partition(
        name="heldout_test", source_split="test", row_ids=np.array([102, 103]),
        labels=np.array(["BenignTraffic", "att_a"], dtype=object),
        features_raw=rep.features_raw["test"].iloc[18:20].reset_index(drop=True),
    )
    with pytest.raises(MembershipError, match="contains no held-out rows"):
        assert_partition_relationships(parts, cfg)


def test_prepare_asserts_full_consistency_and_bindings():
    rep = _make_rep()
    cfg = _config()
    run = prepare(rep, cfg)
    assert run.scaler_bindings["classifier"].fitted_on == FITTED_ON_PERMITTED
    assert run.scaler_bindings["phase2_original"].fitted_on == FITTED_ON_ORIGINAL
    assert run.feature_names == COLS


# --------------------------------------------------------------------------- #
# scaler-identity guards (GCAE compatibility, requirement 8)
# --------------------------------------------------------------------------- #


def test_validate_scaler_binding_mismatch_raises():
    permitted = ScalerBinding("experiment_scaler", FITTED_ON_PERMITTED)
    original = ScalerBinding("phase2_scaler", FITTED_ON_ORIGINAL)

    validate_scaler_binding(permitted, FITTED_ON_PERMITTED, "ok")
    validate_scaler_binding(original, FITTED_ON_ORIGINAL, "ok")
    with pytest.raises(ScalerIdentityError):
        validate_scaler_binding(permitted, FITTED_ON_ORIGINAL, "mismatch")


def test_gcae_block_scaler_guard_rejects_experiment_scaled_blocks():
    rep = _make_rep()
    run = prepare(rep, _config())

    # Frozen GCAE must NEVER receive experiment-scaled features.
    with pytest.raises(ScalerIdentityError):
        assert_gcae_block_scaler(run.scaler_bindings["classifier"], "gcae_scoring")

    # The original Phase 2 scaler is the GCAE's native space - accepted.
    assert_gcae_block_scaler(run.scaler_bindings["phase2_original"], "gcae_scoring")


# --------------------------------------------------------------------------- #
# output-path safety (requirement 9)
# --------------------------------------------------------------------------- #


def test_fresh_output_path_rejects_reserved_names():
    with pytest.raises(OutputPathError, match="reserved"):
        fresh_output_path(Path("data/processed/phase3_results.json"))


def test_fresh_output_path_rejects_existing_files(tmp_path):
    existing = tmp_path / "phase15_whatever.json"
    existing.write_text("{}", encoding="utf-8")
    with pytest.raises(OutputPathError, match="already exists"):
        fresh_output_path(existing)
    # Explicit overwrite is allowed.
    assert fresh_output_path(existing, overwrite=True) == existing


def test_fresh_output_path_creates_parents_and_returns_path(tmp_path):
    target = tmp_path / "new" / "phase15_results.json"
    p = fresh_output_path(target)
    assert p == target
    assert p.parent.exists()


def test_output_paths_are_new_phase15_names(tmp_path):
    cfg = _config(output_dir=tmp_path)
    for key, p in output_paths(cfg).items():
        assert p.name.startswith("phase15_"), key
        assert p.name not in r15.RESERVED_ARTIFACT_NAMES


# --------------------------------------------------------------------------- #
# execution gate + dry-run plan
# --------------------------------------------------------------------------- #


def test_execution_gate_blocks_by_default():
    cfg = _config()
    assert cfg.execute is False
    with pytest.raises(Phase15ExecutionBlocked):
        run_experiment(cfg)


def test_build_execution_plan_enumerates_stages_and_new_outputs(tmp_path):
    # Use a REAL dataset class so metadata validation passes.
    cfg = Phase15Config(
        experiment_tag="primary",
        primary_heldout_classes=("Recon-HostDiscovery",),
        output_dir=tmp_path,
    )
    plan = build_execution_plan(cfg, meta=load_phase2_metadata())
    assert plan["execution_gated"] is True
    assert plan["problems"] == []

    stage_names = [s["stage"] for s in plan["steps"]]
    for expected in (
        "prepare",
        "fit_classifier",
        "select_classifier_threshold",
        "score_heldout_classifier",
        "gcae_threshold_reselection",
        "score_heldout_gcae",
        "production_control",
        "report",
    ):
        assert expected in stage_names

    for p in plan["output_paths"].values():
        name = Path(p).name
        assert name.startswith("phase15_")
        assert name not in r15.RESERVED_ARTIFACT_NAMES


def test_main_dry_run_returns_zero_without_training_or_writes(tmp_path, monkeypatch):
    monkeypatch.setattr(
        r15,
        "output_paths",
        lambda cfg: {k: tmp_path / "phase15_primary" / v.name for k, v in output_paths(cfg).items()},
    )
    rc = r15.main(["--sanity"])
    assert rc == 0
    # Dry-run must not create the experiment output files nor train anything.
    assert not (tmp_path / "phase15_primary" / "phase15_experiment_results.json").exists()


# --------------------------------------------------------------------------- #
# fix 4: dry-run planning is side-effect-free
# --------------------------------------------------------------------------- #

REAL_HELDOUT = "Recon-HostDiscovery"


def test_check_output_path_has_no_filesystem_side_effect(tmp_path):
    target = tmp_path / "nested" / "deeper" / "phase15_scores.csv"
    assert check_output_path(target) == target
    assert not target.parent.exists()


def test_dry_run_planning_does_not_create_output_directories(tmp_path):
    cfg = Phase15Config(
        experiment_tag="primary",
        primary_heldout_classes=(REAL_HELDOUT,),
        output_dir=tmp_path,
    )
    plan = build_execution_plan(cfg, meta=load_phase2_metadata())
    assert plan["problems"] == []
    # Planning must not materialise the phase15_* directory tree.
    assert not (tmp_path / "phase15_primary").exists()


# --------------------------------------------------------------------------- #
# fix 1: reproduction verification gates the execution path
# --------------------------------------------------------------------------- #


class _OkResult:
    ok = True
    checks: list = []

    def to_dict(self):
        return {"ok": True, "checks": []}


class _FailedCheck:
    def __init__(self, description: str, detail: str = "", passed: bool = False):
        self.description = description
        self.detail = detail
        self.passed = passed


class _FailedResult:
    ok = False

    def __init__(self):
        self.checks = [_FailedCheck("scaled train multiset matches", "mismatch at row 3")]


def _real_heldout_config(**overrides) -> Phase15Config:
    defaults = dict(
        experiment_tag="primary",
        primary_heldout_classes=(REAL_HELDOUT,),
        # The execution gate is bypassed only so the mocked orchestration body is
        # reachable; every heavy stage is monkeypatched in these tests and no
        # dataset is processed, no model is trained.
        execute=True,
    )
    defaults.update(overrides)
    return Phase15Config(**defaults)


def _real_rep() -> ReproducedSplits:
    """Synthetic splits whose held-out label is a REAL dataset class."""
    rng = np.random.default_rng(7)

    def feat(n: int) -> pd.DataFrame:
        return pd.DataFrame(rng.normal(size=(n, 3)), columns=COLS)

    train_labels = np.array(["BenignTraffic"] * 20 + ["att_a"] * 20 + [REAL_HELDOUT] * 20, dtype=object)
    val_labels = np.array(["BenignTraffic"] * 8 + ["att_a"] * 8 + [REAL_HELDOUT] * 8, dtype=object)
    test_labels = np.array(["BenignTraffic"] * 10 + ["att_a"] * 8 + [REAL_HELDOUT] * 6, dtype=object)
    f_train, f_val, f_test = feat(60), feat(24), feat(24)
    return ReproducedSplits(
        row_ids={
            "train": np.arange(60, dtype=np.int64),
            "val": np.arange(60, 84, dtype=np.int64),
            "test": np.arange(84, 108, dtype=np.int64),
        },
        labels={"train": train_labels, "val": val_labels, "test": test_labels},
        features_raw={"train": f_train, "val": f_val, "test": f_test},
        features_raw_pre_impute={"train": f_train.copy(), "val": f_val.copy(), "test": f_test.copy()},
        feature_names=list(COLS),
        post_dedup_rows=108,
        duplicate_rows_dropped=0,
        feature_count_before_preprocessing=3,
        removed_features=[],
        random_state=42,
        stratified=True,
    )


def test_run_experiment_aborts_when_reproduction_unverified(monkeypatch):
    cfg = _real_heldout_config()
    called = {"prepare": False}

    monkeypatch.setattr(r15, "load_raw_dataset", lambda *a, **k: object())
    monkeypatch.setattr(r15, "reproduce_split", lambda *a, **k: _real_rep())
    monkeypatch.setattr(r15, "verify_reproduction", lambda *a, **k: _FailedResult())

    def _prepare(*a, **k):
        called["prepare"] = True
        raise AssertionError("prepare must not run when verification fails")

    monkeypatch.setattr(r15, "prepare", _prepare)

    with pytest.raises(r15.Phase15Error, match="reproduced Phase 2 split"):
        run_experiment(cfg)
    assert called["prepare"] is False


def test_run_experiment_verifies_reproduction_before_prepare(monkeypatch):
    cfg = _real_heldout_config()
    calls: list = []

    monkeypatch.setattr(r15, "load_raw_dataset", lambda *a, **k: object())
    monkeypatch.setattr(r15, "reproduce_split", lambda *a, **k: _real_rep())
    monkeypatch.setattr(
        r15, "verify_reproduction", lambda *a, **k: calls.append("verify") or _OkResult()
    )

    class _ReachedPrepare(Exception):
        pass

    def _prepare(*a, **k):
        calls.append("prepare")
        raise _ReachedPrepare()

    monkeypatch.setattr(r15, "prepare", _prepare)

    with pytest.raises(_ReachedPrepare):
        run_experiment(cfg)
    assert calls == ["verify", "prepare"]


# --------------------------------------------------------------------------- #
# fix 2: classifier imputation excludes held-out rows
# --------------------------------------------------------------------------- #


def _impute_trap_rep() -> ReproducedSplits:
    """Held-out rows carry extreme values; including them shifts the median.

    Also injects a NaN into a permitted-train cell (f2 row 0) and a NaN into a
    held-out test cell (f1 row 8) so we can prove which statistic is applied.
    """

    def frame(rows) -> pd.DataFrame:
        return pd.DataFrame(rows, columns=COLS, dtype=np.float64)

    train_pre = frame(
        [
            [1, np.nan, 1],
            [2, 2, 2],
            [3, 3, 3],
            [4, 4, 4],
            [5, 5, 5],
            [6, 6, 6],
            [7, 7, 7],
            [8, 8, 8],
            [100, 100, 100],
            [100, 100, 100],
            [100, 100, 100],
            [100, 100, 100],
        ]
    )
    val_pre = frame([[1, 1, 1]] * 4 + [[2, 2, 2]] * 4 + [[3, 3, 3]] * 4)
    test_pre = frame(
        [[0.1, 0, 0], [0.2, 0, 0], [0.3, 0, 0], [0.4, 0, 0]]
        + [[1, 1, 1]] * 4
        + [[np.nan, 9, 9], [100, 9, 9], [100, 9, 9], [100, 9, 9]]
    )

    def phase2_imputed(pre: pd.DataFrame) -> pd.DataFrame:
        return pre.fillna(pre.median(numeric_only=True))

    return ReproducedSplits(
        row_ids={
            "train": np.arange(0, 12, dtype=np.int64),
            "val": np.arange(12, 24, dtype=np.int64),
            "test": np.arange(24, 36, dtype=np.int64),
        },
        labels={
            "train": np.array(["BenignTraffic"] * 4 + ["att_a"] * 4 + ["held_x"] * 4, dtype=object),
            "val": np.array(["BenignTraffic"] * 4 + ["att_a"] * 4 + ["held_x"] * 4, dtype=object),
            "test": np.array(["BenignTraffic"] * 4 + ["att_a"] * 4 + ["held_x"] * 4, dtype=object),
        },
        features_raw={
            "train": phase2_imputed(train_pre),
            "val": phase2_imputed(val_pre),
            "test": phase2_imputed(test_pre),
        },
        features_raw_pre_impute={"train": train_pre, "val": val_pre, "test": test_pre},
        feature_names=list(COLS),
        post_dedup_rows=36,
        duplicate_rows_dropped=0,
        feature_count_before_preprocessing=3,
        removed_features=[],
        random_state=42,
        stratified=True,
    )


def test_classifier_imputer_is_fitted_on_permitted_train_rows_only():
    rep = _impute_trap_rep()
    run = prepare(rep, _config())

    train_pre = rep.features_raw_pre_impute["train"]
    expected = train_pre.iloc[:8].median(numeric_only=True)  # permitted rows only
    full_train = train_pre.median(numeric_only=True)  # includes held-out rows

    assert run.classifier_imputer is not None
    assert run.classifier_imputer["f1"] == pytest.approx(expected["f1"])
    # Sanity: the held-out-inclusive median really is different (trap works).
    assert full_train["f1"] == pytest.approx(6.5)
    assert run.classifier_imputer["f1"] != pytest.approx(full_train["f1"])
    # f2 had a NaN in a permitted row; median ignores NaN.
    assert run.classifier_imputer["f2"] == pytest.approx(expected["f2"])


def test_classifier_features_fill_heldout_nan_with_permitted_statistic():
    rep = _impute_trap_rep()
    run = prepare(rep, _config())

    expected_f1 = rep.features_raw_pre_impute["train"].iloc[:8]["f1"].median()
    heldout = run.classifier_features("heldout_test")
    assert not heldout.isna().any().any()
    # The held-out NaN is filled with the permitted-train median (4.5), NOT the
    # Phase-2/held-out-inclusive value (6.5) nor the split-local median (1.0).
    assert heldout["f1"].iloc[0] == pytest.approx(expected_f1)
    assert heldout["f1"].iloc[0] == pytest.approx(4.5)


# --------------------------------------------------------------------------- #
# fix 3: strengthened Phase 2 scaler identity check
# --------------------------------------------------------------------------- #


def test_validate_phase2_scaler_identity_checks_features_and_params():
    from sklearn.preprocessing import StandardScaler

    rep = _make_rep()
    run = prepare(rep, _config())
    scaler = StandardScaler().fit(rep.features_raw["train"][COLS].to_numpy(np.float64))
    meta = {
        "scaler_params": {"with_mean": True, "with_std": True},
        "feature_names": list(COLS),
    }

    report = r15.validate_phase2_scaler_identity(scaler, run, meta=meta)
    assert report["feature_order_verified_against_metadata"] is True
    # Metadata does not record coefficients, so we must NOT claim they match.
    assert report["coefficients_verified"] is False
    assert report["n_features_in"] == len(COLS)

    # Wrong feature order must be rejected (scaler would hit wrong columns).
    bad_order = {
        "scaler_params": {"with_mean": True, "with_std": True},
        "feature_names": list(reversed(COLS)),
    }
    with pytest.raises(r15.ScalerIdentityError, match="feature order"):
        r15.validate_phase2_scaler_identity(scaler, run, meta=bad_order)

    # Parameter mismatch must be rejected.
    bad_params = {
        "scaler_params": {"with_mean": False, "with_std": True},
        "feature_names": list(COLS),
    }
    with pytest.raises(r15.ScalerIdentityError, match="with_mean"):
        r15.validate_phase2_scaler_identity(scaler, run, meta=bad_params)

    # A non-StandardScaler object must be rejected.
    with pytest.raises(r15.ScalerIdentityError, match="StandardScaler"):
        r15.validate_phase2_scaler_identity(object(), run, meta=meta)

    # Missing metadata feature order cannot be verified -> refuse to trust it.
    with pytest.raises(r15.ScalerIdentityError, match="feature order"):
        r15.validate_phase2_scaler_identity(scaler, run, meta={"scaler_params": {}})


# --------------------------------------------------------------------------- #
# fix 4 (artifacts): the report stage persists every declared artifact
# --------------------------------------------------------------------------- #


class _FakeEval:
    def to_dict(self):
        return {"fake": True}


def test_run_experiment_writes_all_declared_artifacts(tmp_path, monkeypatch):
    import ml.anomaly.predict as anomaly_predict
    import ml.classification.predict as clf_predict

    cfg = _real_heldout_config(output_dir=tmp_path)

    monkeypatch.setattr(r15, "load_raw_dataset", lambda *a, **k: object())
    monkeypatch.setattr(r15, "reproduce_split", lambda *a, **k: _real_rep())
    monkeypatch.setattr(r15, "verify_reproduction", lambda *a, **k: _OkResult())

    def _stub_fit(run, config=None):
        return r15.FittedClassifier(
            trained="MODEL",
            scaler="SCALER",
            binding=run.scaler_bindings["classifier"],
            feature_names=list(run.feature_names),
            imputer=run.classifier_imputer,
        )

    monkeypatch.setattr(r15, "fit_classifier", _stub_fit)
    monkeypatch.setattr(
        r15,
        "select_classifier_threshold",
        lambda *a, **k: {"threshold": 0.5, "selected_on_split": "permitted_validation_only"},
    )
    monkeypatch.setattr(
        r15,
        "score_heldout_classifier",
        lambda *a, **k: r15.ClassifierHeldoutResult(
            threshold=0.5,
            evaluation=_FakeEval(),
            near_duplicate_summary={"minimum_distance": 0.11},
            scored_partition_rows=2,
            scores=pd.DataFrame(
                {
                    "row_position": [0, 1],
                    "label": ["BenignTraffic", REAL_HELDOUT],
                    "is_heldout": [False, True],
                    "malicious_probability": [0.1, 0.9],
                    "flagged_malicious": [False, True],
                }
            ),
        ),
    )
    monkeypatch.setattr(
        r15, "gcae_reselect_threshold", lambda *a, **k: {"threshold": 0.4, "feature_space": "original_X_train"}
    )
    monkeypatch.setattr(
        r15,
        "score_heldout_gcae",
        lambda *a, **k: r15.GcaeHeldoutResult(
            threshold=0.4,
            evaluation=_FakeEval(),
            scored_partition_rows=2,
            scores=pd.DataFrame(
                {
                    "row_position": [0, 1],
                    "is_heldout": [False, True],
                    "reconstruction_error": [0.01, 0.9],
                    "anomaly_score": [1.0, 5.0],
                    "percentile_score": [50.0, 99.0],
                    "flagged_anomalous": [False, True],
                }
            ),
        ),
    )
    monkeypatch.setattr(r15, "production_control", lambda *a, **k: {"arm": "deleted_class_production_control", "evaluation": {}})
    monkeypatch.setattr(anomaly_predict, "load_detector", lambda *a, **k: object())
    monkeypatch.setattr(clf_predict, "load_detector", lambda *a, **k: object())

    r15.run_experiment(cfg)

    for key, path in output_paths(cfg).items():
        assert path.exists(), f"declared artifact {key} was not written: {path}"

    # --- M3: merged scores CSV has exactly one is_heldout and a deterministic
    # column order (not merely the presence of individual columns). ---
    scores = pd.read_csv(output_paths(cfg)["scores_csv"])
    assert len(scores) == 2
    assert list(scores.columns) == [
        "row_position",
        "label",
        "is_heldout",
        "anomaly_score",
        "flagged_anomalous",
        "flagged_malicious",
        "malicious_probability",
        "percentile_score",
        "reconstruction_error",
    ]
    assert list(scores.columns).count("is_heldout") == 1
    assert "is_heldout_x" not in scores.columns
    assert "is_heldout_y" not in scores.columns

    # --- M4: metadata records reproduction verification, scaler-identity
    # reports, environment/versions, and never claims coefficient identity. ---
    meta = json.loads(output_paths(cfg)["metadata_json"].read_text(encoding="utf-8"))
    assert meta["phase"] == 15
    assert meta["experiment_tag"] == "primary"
    assert meta["config"]["execute"] is True
    assert meta["processed_dir"]
    assert meta["phase2_reproduction_verification"] == {"ok": True, "checks": []}
    assert isinstance(meta["phase2_scaler_identity_reports"], list)
    env = meta["environment"]
    assert env["python_version"]
    assert env["platform"]
    assert "dependencies" in env and "numpy" in env["dependencies"]
    assert "not verified" in meta["scaler_coefficient_identity_note"].lower()

    # The results file also carries the same provenance block.
    results = json.loads(output_paths(cfg)["results_json"].read_text(encoding="utf-8"))
    assert results["provenance"] == meta


# --------------------------------------------------------------------------- #
# M1: processed_dir consistency for frozen Phase 2 loads
# --------------------------------------------------------------------------- #


def test_prepare_records_processed_dir(tmp_path):
    rep = _make_rep()
    run = prepare(rep, _config(), processed_dir=tmp_path)
    assert Path(run.processed_dir) == tmp_path
    # The historical default is preserved.
    assert Path(prepare(rep, _config()).processed_dir) == Path("data/processed")


def _write_phase2_dir(base: Path) -> None:
    import pickle

    from sklearn.preprocessing import StandardScaler

    base.mkdir(parents=True, exist_ok=True)
    scaler = StandardScaler().fit(np.zeros((4, len(COLS))))
    (base / "scaler.pkl").write_bytes(pickle.dumps(scaler))
    (base / "preprocessing_metadata.json").write_text(
        json.dumps(
            {
                "scaler_params": {"with_mean": True, "with_std": True},
                "feature_names": list(COLS),
            }
        ),
        encoding="utf-8",
    )


def test_load_validated_phase2_scaler_uses_run_processed_dir_and_records_report(tmp_path):
    from sklearn.preprocessing import StandardScaler

    _write_phase2_dir(tmp_path)
    run = prepare(_make_rep(), _config(), processed_dir=tmp_path)

    scaler = r15.load_validated_phase2_scaler(run, context="unit_test_context")

    assert isinstance(scaler, StandardScaler)
    assert len(run.scaler_identity_reports) == 1
    report = run.scaler_identity_reports[0]
    assert report["context"] == "unit_test_context"
    assert report["feature_order_verified_against_metadata"] is True
    # Must not claim coefficient identity from metadata alone.
    assert report["coefficients_verified"] is False


def test_load_validated_phase2_scaler_missing_dir_raises(tmp_path):
    run = prepare(_make_rep(), _config(), processed_dir=tmp_path / "absent")
    with pytest.raises(FileNotFoundError):
        r15.load_validated_phase2_scaler(run)


# --------------------------------------------------------------------------- #
# M2: classifier path fails closed without pre-imputation frames
# --------------------------------------------------------------------------- #


def _rep_without_pre_impute() -> ReproducedSplits:
    rep = _make_rep()
    return ReproducedSplits(
        row_ids=rep.row_ids,
        labels=rep.labels,
        features_raw=rep.features_raw,
        features_raw_pre_impute={},  # contract violation: no pre-impute frames
        feature_names=rep.feature_names,
        post_dedup_rows=rep.post_dedup_rows,
        duplicate_rows_dropped=rep.duplicate_rows_dropped,
        feature_count_before_preprocessing=rep.feature_count_before_preprocessing,
        removed_features=rep.removed_features,
        random_state=rep.random_state,
        stratified=rep.stratified,
    )


def test_prepare_fails_closed_without_pre_impute_frames():
    with pytest.raises(r15.Phase15Error, match="pre-imputation features are missing"):
        prepare(_rep_without_pre_impute(), _config())


def test_classifier_features_fails_closed_without_pre_impute_frames():
    run = prepare(_make_rep(), _config())
    src = run.partitions["heldout_test"]
    # Replace with a partition that carries no pre-imputation frame.
    run.partitions["heldout_test"] = Partition(
        name="heldout_test",
        source_split="test",
        row_ids=src.row_ids,
        labels=src.labels,
        features_raw=src.features_raw,
    )
    with pytest.raises(r15.Phase15Error, match="pre-imputation features are missing"):
        run.classifier_features("heldout_test")


# --------------------------------------------------------------------------- #
# M3: scores CSV schema is deduplicated and deterministic
# --------------------------------------------------------------------------- #


def test_write_scores_csv_single_is_heldout_and_deterministic_columns(tmp_path):
    clf = pd.DataFrame(
        {
            "row_position": [1, 0],
            "label": ["held_x", "BenignTraffic"],
            "is_heldout": [True, False],
            "malicious_probability": [0.9, 0.1],
            "flagged_malicious": [True, False],
        }
    )
    gcae = pd.DataFrame(
        {
            "row_position": [0, 1],
            "is_heldout": [False, True],
            "reconstruction_error": [0.2, 0.9],
            "anomaly_score": [1.0, 5.0],
            "percentile_score": [50.0, 99.0],
            "flagged_anomalous": [False, True],
        }
    )
    out = tmp_path / "phase15_heldout_scores.csv"
    r15.write_scores_csv(out, clf, gcae)

    df = pd.read_csv(out)
    assert list(df.columns) == [
        "row_position",
        "label",
        "is_heldout",
        "anomaly_score",
        "flagged_anomalous",
        "flagged_malicious",
        "malicious_probability",
        "percentile_score",
        "reconstruction_error",
    ]
    assert list(df.columns).count("is_heldout") == 1
    assert list(df["row_position"]) == [0, 1]
    # is_heldout comes from the first arm and stays aligned after the sort.
    assert list(df["is_heldout"]) == [False, True]


# --------------------------------------------------------------------------- #
# M4: reproduction/scaler verification + environment are persisted
# --------------------------------------------------------------------------- #


def test_assert_reproduction_verified_returns_serializable_report(monkeypatch):
    from ml.heldout.split import CheckRecord, VerificationResult

    monkeypatch.setattr(
        r15,
        "verify_reproduction",
        lambda *a, **k: VerificationResult(checks=[CheckRecord("check-x", True, "detail")]),
    )
    report = r15.assert_reproduction_verified(_make_rep())
    assert report == {
        "ok": True,
        "checks": [{"description": "check-x", "passed": True, "detail": "detail"}],
    }
    json.dumps(report)  # must be JSON-serializable


def test_assert_reproduction_verified_raises_on_failure(monkeypatch):
    from ml.heldout.split import CheckRecord, VerificationResult

    monkeypatch.setattr(
        r15,
        "verify_reproduction",
        lambda *a, **k: VerificationResult(checks=[CheckRecord("check-x", False, "bad")]),
    )
    with pytest.raises(r15.Phase15Error, match="does NOT match"):
        r15.assert_reproduction_verified(_make_rep())


def test_collect_environment_reports_python_platform_and_versions():
    env = r15.collect_environment()
    assert env["python_version"]
    assert env["platform"]
    assert env["python_implementation"]
    assert env["dependencies"]["numpy"]
    assert "scikit-learn" in env["dependencies"]
    json.dumps(env)  # must be JSON-serializable
