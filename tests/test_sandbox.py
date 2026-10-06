from __future__ import annotations

from pathlib import Path

import pytest

from sandbox.collector import BehaviourCollector, validate_event
from sandbox.events import BehaviourEvent, BehaviourFeatures
from sandbox.fixtures import ControlledFixtures, SCENARIOS
from sandbox.safety import SandboxSafety, SandboxError
from sandbox.runner import run_scenario, run_all

pytestmark = pytest.mark.skipif(False, reason="")


def test_scenario_normal():
    c = BehaviourCollector()
    f = ControlledFixtures(safety=c.safety)
    evs = f.normal()
    assert len(evs) > 0
    feats = c.aggregate("NORMAL_BEHAVIOUR") if False else None  # placeholder not used
    # better: run
    res = run_scenario("NORMAL_BEHAVIOUR", collector=c)
    assert res["scenario_id"] == "NORMAL_BEHAVIOUR"
    assert res["behaviour_features"]["event_count"] >= 1


def test_high_file_activity():
    res = run_scenario("HIGH_FILE_ACTIVITY")
    assert res["scenario_id"] == "HIGH_FILE_ACTIVITY"
    assert res["file_count"] >= 0


def test_high_data_volume():
    res = run_scenario("HIGH_DATA_VOLUME")
    assert res["scenario_id"] == "HIGH_DATA_VOLUME"


def test_high_connection_activity():
    res = run_scenario("HIGH_CONNECTION_ACTIVITY")
    assert res["connection_count"] >= 0


def test_failed_login_activity():
    res = run_scenario("FAILED_LOGIN_ACTIVITY")
    assert res["failed_login_count"] >= 0


def test_new_destination():
    res = run_scenario("NEW_DESTINATION")
    assert res["new_destination_count"] >= 0


def test_multi_factor_suspicious():
    res = run_scenario("MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR")
    assert "scenario_id" in res


def test_event_validation():
    ev = BehaviourEvent(event_type="t", timestamp=1.0, file_count=1)
    v = validate_event(ev)
    assert v.file_count == 1


def test_malformed_rejected():
    with pytest.raises(ValueError):
        validate_event({"event_type": "t", "timestamp": "bad"})


def test_negative_rejected():
    with pytest.raises(ValueError):
        validate_event({"event_type": "t", "timestamp": 1.0, "file_count": -1})


def test_sandbox_path_validation():
    s = SandboxSafety()
    p = s.ensure_inside(s.allowed_root / "runtime" / "x.txt")
    assert p.is_absolute()


def test_outside_sandbox_rejected():
    s = SandboxSafety()
    import os
    bad = Path(r"C:\Windows\System32\config")
    try:
        s.ensure_inside(bad)
        assert False
    except SandboxError:
        assert True


def test_traversal_rejected():
    s = SandboxSafety()
    try:
        s.ensure_inside(s.allowed_root.parent / "outside.txt")
        assert False
    except SandboxError:
        assert True


def test_unsupported_executable_rejected():
    s = SandboxSafety()
    try:
        s.reject_executable("bad.exe")
        assert False
    except SandboxError:
        assert True


def test_no_external_network():
    s = SandboxSafety()
    try:
        s.reject_network_execution_request()
        assert False
    except SandboxError:
        assert True


def test_no_external_process():
    s = SandboxSafety()
    try:
        s.reject_external_process_request()
        assert False
    except SandboxError:
        assert True


def test_deterministic_fixture_output():
    f = ControlledFixtures()
    a = f.normal()
    b = f.normal()
    # same structure
    assert len(a) == len(b)
    assert a[0].event_type == b[0].event_type


def test_behaviour_aggregation():
    c = BehaviourCollector()
    from sandbox.events import BehaviourEvent
    import time
    ts = time.time()
    c.record(BehaviourEvent(event_type="a", timestamp=ts, file_count=2))
    c.record(BehaviourEvent(event_type="b", timestamp=ts+0.1, file_count=3))
    feats = c.aggregate("X")
    assert feats.file_count == 5


def test_evidence_serialization(tmp_path):
    c = BehaviourCollector(out_dir=tmp_path)
    from sandbox.events import BehaviourEvent
    import time
    ts = time.time()
    c.record(BehaviourEvent(event_type="a", timestamp=ts))
    feats = c.aggregate("Y")
    p = c.save_evidence(feats, "test.json")
    assert p.exists()
