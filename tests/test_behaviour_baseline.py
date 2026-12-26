"""Tests for the deterministic synthetic normal behaviour baseline.

All baseline files are written to temporary paths only. The real
``data/models/behaviour_baseline.json`` is never read or written by these
tests, and no trained ML model or dataset is loaded.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from pathlib import Path

import pytest

from backend.app.services import behaviour_service
from ml.behaviour import baseline as baseline_module
from ml.behaviour.baseline import (
    BehaviourBaseline,
    create_baseline_from_normal,
)
from ml.behaviour.scoring import BehaviourScorer
from ml.behaviour.validation import BEHAVIOUR_NUMERIC_FIELDS, validate_features
from sandbox.collector import BehaviourCollector
from sandbox.fixtures import ControlledFixtures, SCENARIOS


# Recorded SHA256 of the approved active diverse baseline, and of the
# ORIGINAL zero-variance backup. Neither real file may change during these
# tests. This guard fails the test run immediately if either file is modified.
REAL_BASELINE_PATH = Path("data/models/behaviour_baseline.json")
BACKUP_BASELINE_PATH = Path(
    "data/models/behaviour_baseline.zero_variance.bak.json"
)
# Approved SHA-256 of the active 48-sample diverse_normal_v1 baseline.
APPROVED_BASELINE_SHA256 = (
    "4c71cfc7d5eb93cf6a3a527896f86e29fedd263a5dfcb255f5dc4c377ea92e10"
)
# SHA-256 of the original zero-variance baseline (must never change).
ORIGINAL_BASELINE_SHA256 = (
    "3b2adff6bb8682a8d79e3333894ec5d5df86db639d70327fb9cc37d78b4a9829"
)


def _sha256(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _assert_real_baselines_unchanged():
    assert REAL_BASELINE_PATH.exists(), "Active behaviour_baseline.json is missing"
    actual = _sha256(REAL_BASELINE_PATH)
    assert actual == APPROVED_BASELINE_SHA256, (
        "REAL behaviour_baseline.json changed during tests: "
        f"expected {APPROVED_BASELINE_SHA256}, got {actual}"
    )
    assert BACKUP_BASELINE_PATH.exists(), (
        "Zero-variance behaviour baseline backup is missing"
    )
    backup = _sha256(BACKUP_BASELINE_PATH)
    assert backup == ORIGINAL_BASELINE_SHA256, (
        "Original behaviour baseline backup changed: "
        f"expected {ORIGINAL_BASELINE_SHA256}, got {backup}"
    )


@pytest.fixture(scope="session", autouse=True)
def _guard_real_baseline_for_whole_session():
    """Record the real baseline hash before any test and verify after."""
    _assert_real_baselines_unchanged()
    yield
    _assert_real_baselines_unchanged()


@pytest.fixture(autouse=True)
def isolated_behaviour_baseline(tmp_path, monkeypatch):
    """Redirect the behaviour service baseline to a temporary path.

    Runs before every test in this module (autouse, function scope) so no
    service function can reach the real baseline. It also resets the shared
    ``_scorer`` cache before and after the test, and checks the real baseline
    hash on both sides.
    """
    _assert_real_baselines_unchanged()

    tmp_baseline = tmp_path / "behaviour_baseline.json"
    # Patch the service module name (used by _get_scorer/rebuild_baseline)
    # and the baseline module name (defensive, for any direct module use).
    monkeypatch.setattr(
        behaviour_service, "DEFAULT_BASELINE_PATH", tmp_baseline
    )
    monkeypatch.setattr(
        baseline_module, "DEFAULT_BASELINE_PATH", tmp_baseline
    )

    # Reset the process-global cache directly (not via monkeypatch): its
    # teardown order must not restore a stale scorer. Set to None before and
    # after every test.
    behaviour_service._scorer = None
    try:
        yield tmp_baseline
    finally:
        behaviour_service._scorer = None
        # Temporary baseline file is inside tmp_path; remove it explicitly
        # and let pytest remove tmp_path itself.
        try:
            tmp_baseline.unlink()
        except FileNotFoundError:
            pass
        _assert_real_baselines_unchanged()


PROTECTED_ZERO_FIELDS = (
    "failed_login_count",
    "new_destination_count",
    "device_change",
)
VARIABLE_FIELDS = tuple(
    name for name in BEHAVIOUR_NUMERIC_FIELDS if name not in PROTECTED_ZERO_FIELDS
)


def _observations(count=48, seed=20260101):
    """Aggregate generated samples through the real collector path."""
    fixtures = ControlledFixtures()
    observations = []
    for events in fixtures.normal_baseline_samples(count=count, seed=seed):
        collector = BehaviourCollector(safety=fixtures.safety)
        for event in events:
            collector.record(event)
        observations.append(collector.aggregate("SAMPLE").to_dict())
    return observations


def _normal_sample_observation(seed=777):
    """One light synthetic normal observation (not written to disk)."""
    fixtures = ControlledFixtures()
    sample = fixtures.normal_baseline_samples(count=2, seed=seed)[0]
    collector = BehaviourCollector(safety=fixtures.safety)
    for event in sample:
        collector.record(event)
    return collector.aggregate("NORMAL_SAMPLE").to_dict()


def _baseline_stds(baseline):
    features = baseline.baseline["features"]
    return {name: features[name]["std"] for name in BEHAVIOUR_NUMERIC_FIELDS}


# ---------------------------------------------------------------------------
# Generator properties
# ---------------------------------------------------------------------------


def test_generator_is_deterministic_for_fixed_seed():
    fixtures = ControlledFixtures()
    first = fixtures.normal_baseline_samples(count=48, seed=20260101)
    second = ControlledFixtures().normal_baseline_samples(count=48, seed=20260101)
    assert len(first) == len(second) == 48
    assert [e.to_dict() for e in first[0]] == [e.to_dict() for e in second[0]]
    assert [e.to_dict() for e in first[-1]] == [e.to_dict() for e in second[-1]]


def test_generator_returns_48_samples_with_normal_only_events():
    fixtures = ControlledFixtures()
    samples = fixtures.normal_baseline_samples(count=48, seed=20260101)
    assert len(samples) == 48
    for events in samples:
        assert 2 <= len(events) <= 8
        for event in events:
            assert event.failed_login_count == 0
            assert event.new_destination_count == 0
            assert event.device_change == 0
            assert event.event_type in ("data", "file_read", "file_write")
            assert event.timestamp > 0


def test_generated_samples_are_internally_consistent_and_in_range():
    observations = _observations()
    assert len(observations) == 48

    for obs in observations:
        features = validate_features(obs)
        assert set(features) == set(BEHAVIOUR_NUMERIC_FIELDS)
        for name, value in features.items():
            assert value >= 0.0, name
        # Normal-only protected fields.
        for name in PROTECTED_ZERO_FIELDS:
            assert features[name] == 0.0, name
        # Bounds from the approved synthetic ranges.
        assert 0.0 <= features["file_count"] <= 3.0
        assert 0.0 <= features["bytes_read"] <= 8.0
        assert 0.0 <= features["bytes_written"] <= 8.0
        assert 0.0 <= features["data_volume"] <= 4000.0
        assert 0.0 <= features["duration"] <= 100.0
        assert 0.0 <= features["connection_count"] <= 10.0
        assert 0.0 <= features["access_frequency"] <= 6.0
        assert 0.0 <= features["destination_count"] <= 3.0
        assert 2.0 <= features["event_count"] <= 8.0
        # Consistency: no destinations without connections, and never more
        # destinations than connections.
        assert features["destination_count"] <= features["connection_count"]


def test_new_baseline_has_variation_and_keeps_protected_fields_zero():
    baseline = create_baseline_from_normal(
        _observations(),
        metadata={"generator": "test", "sample_count": 48, "seed": 20260101},
    )
    stds = _baseline_stds(baseline)

    for name in VARIABLE_FIELDS:
        assert stds[name] > 0.0, f"{name} must have non-zero std"
    for name in PROTECTED_ZERO_FIELDS:
        assert stds[name] == 0.0, f"{name} must stay zero-std"

    features = baseline.baseline["features"]
    for name in BEHAVIOUR_NUMERIC_FIELDS:
        assert features[name]["count"] == 48.0

    # At least 3 distinct values for each variable field in the raw samples.
    validated = [validate_features(obs) for obs in _observations()]
    for name in VARIABLE_FIELDS:
        values = {row[name] for row in validated}
        assert len(values) >= 3, f"{name} has too few distinct values"


def test_observations_match_direct_statistics():
    observations = _observations()
    validated = [validate_features(obs) for obs in observations]
    baseline = create_baseline_from_normal(observations)
    features = baseline.baseline["features"]
    for name in BEHAVIOUR_NUMERIC_FIELDS:
        values = [row[name] for row in validated]
        assert features[name]["mean"] == pytest.approx(statistics.fmean(values))
        assert features[name]["std"] == pytest.approx(statistics.pstdev(values))


def test_existing_named_scenarios_are_preserved():
    assert SCENARIOS == [
        "NORMAL_BEHAVIOUR",
        "HIGH_FILE_ACTIVITY",
        "HIGH_DATA_VOLUME",
        "HIGH_CONNECTION_ACTIVITY",
        "FAILED_LOGIN_ACTIVITY",
        "NEW_DESTINATION",
        "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR",
    ]
    all_scenarios = ControlledFixtures().generate_all()
    assert set(all_scenarios) == set(SCENARIOS)


# ---------------------------------------------------------------------------
# Baseline metadata and backward compatibility
# ---------------------------------------------------------------------------


def test_metadata_roundtrip_save_load(tmp_path):
    baseline = create_baseline_from_normal(
        _observations(count=6),
        baseline_id="baseline_test",
        metadata={"generator": "diverse_normal_v1", "sample_count": 6, "seed": 42},
    )
    path = tmp_path / "baseline.json"
    baseline.save(path)
    loaded = BehaviourBaseline.load(path)
    assert loaded.baseline_id == "baseline_test"
    assert loaded.generator == "diverse_normal_v1"
    assert loaded.sample_count == 6
    assert loaded.seed == 42
    assert loaded.baseline == baseline.baseline


def test_old_baseline_file_without_metadata_still_loads(tmp_path):
    obs = _observations(count=2)[0]
    old = create_baseline_from_normal([obs], baseline_id="old_id")
    old_data = {
        "baseline_id": old.baseline_id,
        "created_at": old.created_at,
        "baseline": old.baseline,
    }
    path = tmp_path / "old_baseline.json"
    path.write_text(json.dumps(old_data), encoding="utf-8")

    loaded = BehaviourBaseline.load(path)
    assert loaded.baseline_id == "old_id"
    assert loaded.generator is None
    assert loaded.sample_count is None
    assert loaded.seed is None


def test_old_zero_variance_baseline_is_detected_as_outdated():
    zero_obs = {
        "file_count": 2, "bytes_read": 2, "bytes_written": 2,
        "data_volume": 0, "connection_count": 0, "failed_login_count": 0,
        "destination_count": 0, "new_destination_count": 0,
        "access_frequency": 0, "duration": 0.0, "event_count": 2,
        "device_change": 0,
    }
    old = create_baseline_from_normal([zero_obs] * 3)
    assert behaviour_service._is_current_baseline(old) is False

    new = create_baseline_from_normal(
        _observations(),
        metadata={
            "generator": behaviour_service.BASELINE_GENERATOR,
            "sample_count": behaviour_service.BASELINE_SAMPLE_COUNT,
            "seed": behaviour_service.BASELINE_SEED,
        },
    )
    assert behaviour_service._is_current_baseline(new) is True


# ---------------------------------------------------------------------------
# Service behaviour with temporary baseline paths only
# ---------------------------------------------------------------------------


def test_service_rebuilds_outdated_baseline_at_temp_path(tmp_path, monkeypatch):
    zero_obs = {
        "file_count": 2, "bytes_read": 2, "bytes_written": 2,
        "data_volume": 0, "connection_count": 0, "failed_login_count": 0,
        "destination_count": 0, "new_destination_count": 0,
        "access_frequency": 0, "duration": 0.0, "event_count": 2,
        "device_change": 0,
    }
    old = create_baseline_from_normal([zero_obs] * 3, baseline_id="old_id")
    path = tmp_path / "behaviour_baseline.json"
    old.save(path)

    monkeypatch.setattr(behaviour_service, "DEFAULT_BASELINE_PATH", path)
    monkeypatch.setattr(behaviour_service, "_scorer", None)

    info = behaviour_service.baseline_info()
    assert info["generator"] == behaviour_service.BASELINE_GENERATOR
    assert info["sample_count"] == 48
    assert info["seed"] == behaviour_service.BASELINE_SEED
    assert info["is_current"] is True
    assert info["field_count"] == 12

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["metadata"]["generator"] == behaviour_service.BASELINE_GENERATOR
    assert len(info["zero_std_fields"]) == 3
    assert sorted(info["zero_std_fields"]) == sorted(PROTECTED_ZERO_FIELDS)


def test_service_rebuilds_corrupt_baseline_at_temp_path(tmp_path, monkeypatch):
    path = tmp_path / "behaviour_baseline.json"
    path.write_text("{not valid json", encoding="utf-8")

    monkeypatch.setattr(behaviour_service, "DEFAULT_BASELINE_PATH", path)
    monkeypatch.setattr(behaviour_service, "_scorer", None)

    info = behaviour_service.baseline_info()
    assert info["is_current"] is True
    assert info["generator"] == behaviour_service.BASELINE_GENERATOR
    assert path.exists()


def test_rebuild_baseline_is_deterministic_and_respects_force(tmp_path, monkeypatch):
    path = tmp_path / "behaviour_baseline.json"
    monkeypatch.setattr(behaviour_service, "DEFAULT_BASELINE_PATH", path)
    monkeypatch.setattr(behaviour_service, "_scorer", None)

    first = behaviour_service.rebuild_baseline()
    assert first["baseline_id"] == (
        f"baseline_{behaviour_service.BASELINE_GENERATOR}"
        f"_seed{behaviour_service.BASELINE_SEED}"
    )
    second = behaviour_service.rebuild_baseline(force=False)
    assert second["baseline_id"] == first["baseline_id"]
    assert second["sample_count"] == first["sample_count"] == 48


def test_analyze_contract_is_unchanged_with_temp_baseline(tmp_path, monkeypatch):
    path = tmp_path / "behaviour_baseline.json"
    monkeypatch.setattr(behaviour_service, "DEFAULT_BASELINE_PATH", path)
    monkeypatch.setattr(behaviour_service, "_scorer", None)

    result = behaviour_service.analyze(
        {
            "scenario": "CUSTOM",
            "features": {
                "file_count": 5, "bytes_read": 100, "bytes_written": 100,
                "data_volume": 500, "connection_count": 5,
                "failed_login_count": 3, "destination_count": 2,
                "new_destination_count": 1, "access_frequency": 5,
                "duration": 1.0, "event_count": 5, "device_change": 0,
            },
        }
    )
    assert set(result) == {"behaviour_deviation_score", "category", "deviations"}
    assert 0.0 <= result["behaviour_deviation_score"] <= 100.0
    assert result["category"] in ("LOW", "MEDIUM", "HIGH")
    assert result["deviations"]["scenario_id"] == "custom:CUSTOM"
    assert path.exists()


# ---------------------------------------------------------------------------
# Scoring properties (no forced HIGH category)
# ---------------------------------------------------------------------------


def test_scoring_bounds_order_and_normal_low():
    baseline = create_baseline_from_normal(
        _observations(),
        metadata={
            "generator": behaviour_service.BASELINE_GENERATOR,
            "sample_count": 48,
            "seed": behaviour_service.BASELINE_SEED,
        },
    )
    scorer = BehaviourScorer(baseline=baseline)
    normal_obs = _normal_sample_observation()

    normal = scorer.compare(normal_obs, scenario_id="NORMAL").to_dict()
    assert 0.0 <= normal["overall_deviation_score"] <= 100.0
    assert normal["deviation_category"] == "LOW"

    suspicious = dict(validate_features(normal_obs))
    suspicious["file_count"] = float(suspicious["file_count"]) + 5.0
    suspicious["failed_login_count"] = 3.0
    suspicious["new_destination_count"] = 1.0
    suspicious["connection_count"] = float(suspicious["connection_count"]) + 5.0
    result = scorer.compare(suspicious, scenario_id="SUSPICIOUS").to_dict()
    assert result["overall_deviation_score"] >= normal["overall_deviation_score"]
    assert 0.0 <= result["overall_deviation_score"] <= 100.0


def test_scoring_does_not_mutate_baseline():
    baseline = create_baseline_from_normal(_observations(count=6))
    before = baseline.to_dict()
    scorer = BehaviourScorer(baseline=baseline)
    obs = dict(validate_features(_normal_sample_observation()))
    obs["file_count"] = obs["file_count"] + 1.0
    scorer.compare(obs)
    assert baseline.to_dict() == before


def test_real_baseline_file_is_not_touched_by_these_tests(tmp_path):
    # The autouse fixture must have redirected the service path away from
    # the real file before this test body runs.
    assert behaviour_service._scorer is None
    assert behaviour_service.DEFAULT_BASELINE_PATH != REAL_BASELINE_PATH
    assert behaviour_service.DEFAULT_BASELINE_PATH.parent == tmp_path
    assert baseline_module.DEFAULT_BASELINE_PATH != REAL_BASELINE_PATH
    _assert_real_baselines_unchanged()
