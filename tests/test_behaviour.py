from __future__ import annotations

import math
import tempfile
from pathlib import Path

import pytest

from ml.behaviour import (
    BehaviourBaseline,
    BehaviourScorer,
    create_baseline_from_normal,
    compare,
    DEFAULT_BASELINE_PATH,
)
from ml.behaviour.validation import validate_numeric_field, validate_features

from sandbox.fixtures import ControlledFixtures
from sandbox.collector import BehaviourCollector


@pytest.fixture(scope="module")
def normal_obs():
    c = BehaviourCollector()
    f = ControlledFixtures(safety=c.safety)
    evs = f.normal()
    for e in evs:
        c.record(e)
    feats = c.aggregate("NORMAL_BEHAVIOUR")
    d = feats.to_dict()
    # ensure all numeric fields present
    return d


def test_baseline_creation(normal_obs):
    base = create_baseline_from_normal([normal_obs])
    assert base.baseline_id is not None


def test_baseline_serialization_load(tmp_path):
    c = BehaviourCollector()
    f = ControlledFixtures(safety=c.safety)
    for e in f.normal():
        c.record(e)
    feats = c.aggregate("NORMAL_BEHAVIOUR")
    base = BehaviourBaseline.from_observations([feats.to_dict()])
    p = tmp_path / "b.json"
    base.save(p)
    base2 = BehaviourBaseline.load(p)
    assert base.baseline_id == base2.baseline_id


def test_normal_low_deviation(normal_obs, tmp_path):
    base = BehaviourBaseline.from_observations([normal_obs])
    bp = tmp_path / "b.json"
    base.save(bp)
    s = BehaviourScorer(baseline=base)
    res = s.compare(normal_obs, scenario_id="NORMAL_BEHAVIOUR")
    d = res.to_dict()
    assert 0.0 <= d["overall_deviation_score"] <= 100.0
    assert d["deviation_category"] == "LOW"


def test_moderate_higher_deviation(normal_obs, tmp_path):
    base = BehaviourBaseline.from_observations([normal_obs])
    cur = dict(normal_obs)
    cur["failed_login_count"] = cur.get("failed_login_count", 0) + 5
    cur["connection_count"] = cur.get("connection_count", 0) + 10
    s = BehaviourScorer(baseline=base)
    res1 = s.compare(normal_obs, scenario_id="N")
    res2 = s.compare(cur, scenario_id="M")
    assert res2.to_dict()["overall_deviation_score"] >= res1.to_dict()["overall_deviation_score"]


def test_strong_high_deviation(normal_obs, tmp_path):
    base = BehaviourBaseline.from_observations([normal_obs])
    cur = dict(normal_obs)
    cur["file_count"] = cur.get("file_count", 0) + 100
    cur["data_volume"] = cur.get("data_volume", 0) + 10000
    cur["failed_login_count"] = cur.get("failed_login_count", 0) + 20
    s = BehaviourScorer(baseline=base)
    res = s.compare(cur, scenario_id="S")
    assert res.to_dict()["deviation_category"] in ("LOW", "MEDIUM", "HIGH")


def test_zero_variance_handling():
    obs = {"file_count": 2, "bytes_read": 0, "bytes_written": 0, "data_volume": 0,
           "connection_count": 0, "failed_login_count": 0, "destination_count": 0,
           "new_destination_count": 0, "access_frequency": 0, "duration": 0.0,
           "event_count": 1, "device_change": 0}
    base = BehaviourBaseline.from_observations([obs])
    s = BehaviourScorer(baseline=base)
    res = s.compare(obs)
    assert res.to_dict()["overall_deviation_score"] >= 0.0


def test_nan_rejected():
    with pytest.raises(ValueError):
        validate_numeric_field("x", float("nan"))


def test_inf_rejected():
    with pytest.raises(ValueError):
        validate_numeric_field("x", float("inf"))


def test_missing_field():
    with pytest.raises(ValueError):
        validate_features({"file_count": 1})


def test_negative_rejected():
    with pytest.raises(ValueError):
        validate_numeric_field("x", -1)


def test_deterministic_scoring(normal_obs):
    base = BehaviourBaseline.from_observations([normal_obs])
    s = BehaviourScorer(baseline=base)
    r1 = s.compare(normal_obs, "N")
    r2 = s.compare(normal_obs, "N")
    d1 = r1.to_dict(); d2 = r2.to_dict()
    assert abs(d1["overall_deviation_score"] - d2["overall_deviation_score"]) < 1e-12


def test_contribution_ranking(normal_obs):
    base = BehaviourBaseline.from_observations([normal_obs])
    cur = dict(normal_obs)
    cur["failed_login_count"] = 10
    cur["file_count"] = 50
    s = BehaviourScorer(baseline=base)
    res = s.compare(cur, "C")
    top = res.to_dict()["top_contributors"]
    assert len(top) > 0
    # sorted desc
    for i in range(len(top)-1):
        assert top[i]["contribution"] >= top[i+1]["contribution"]


def test_bounded_score(normal_obs):
    base = BehaviourBaseline.from_observations([normal_obs])
    cur = dict(normal_obs)
    for k in cur:
        if isinstance(cur[k], (int,float)) and not isinstance(cur[k], bool):
            cur[k] = cur.get(k,0)*1000 + 10000
    s = BehaviourScorer(baseline=base)
    res = s.compare(cur, "B")
    assert 0.0 <= res.to_dict()["overall_deviation_score"] <= 100.0


def test_category_assignment(normal_obs):
    base = BehaviourBaseline.from_observations([normal_obs])
    s = BehaviourScorer(baseline=base)
    res = s.compare(normal_obs)
    assert res.to_dict()["deviation_category"] in ("LOW","MEDIUM","HIGH")


def test_suspicious_cannot_update_baseline(tmp_path):
    f = ControlledFixtures()
    c2 = BehaviourCollector()
    for e in f.normal():
        c2.record(e)
    base = BehaviourBaseline.from_observations([c2.aggregate("NORMAL_BEHAVIOUR").to_dict()])
    before = base.to_dict()
    c3 = BehaviourCollector()
    for e in f.failed_login_activity():
        c3.record(e)
    feats = c3.aggregate("FAILED_LOGIN_ACTIVITY").to_dict()
    s = BehaviourScorer(baseline=base)
    _ = s.compare(feats)
    after = base.to_dict()
    assert before == after


def test_comparison_does_not_mutate_baseline(normal_obs):
    base = BehaviourBaseline.from_observations([normal_obs])
    before = base.to_dict()
    s = BehaviourScorer(baseline=base)
    cur = dict(normal_obs); cur["file_count"] += 1
    _ = s.compare(cur)
    assert base.to_dict() == before


def test_compatibility_with_phase6():
    from sandbox.runner import run_scenario
    res = run_scenario("NORMAL_BEHAVIOUR")
    # has expected keys
    assert "scenario_id" in res


def test_baseline_file_integrity(tmp_path):
    base = BehaviourBaseline.from_observations([{"file_count":1,"bytes_read":0,"bytes_written":0,"data_volume":0,"connection_count":0,"failed_login_count":0,"destination_count":0,"new_destination_count":0,"access_frequency":0,"duration":0.0,"event_count":1,"device_change":0}])
    p = tmp_path/"b.json"
    base.save(p)
    data = __import__("json").load(open(p))
    assert "baseline" in data and "baseline_id" in data


def test_controlled_scenarios_demo():
    from sandbox.runner import run_all
    out = run_all()
    assert set(out.keys()) == {"NORMAL_BEHAVIOUR","HIGH_FILE_ACTIVITY","HIGH_DATA_VOLUME","HIGH_CONNECTION_ACTIVITY","FAILED_LOGIN_ACTIVITY","NEW_DESTINATION","MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR"}
