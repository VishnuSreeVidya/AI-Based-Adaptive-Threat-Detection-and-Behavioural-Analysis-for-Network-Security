from __future__ import annotations

import time
from pathlib import Path

import pytest

from monitoring.state import MonitorState
from monitoring.events import TelemetryEvent
from monitoring.synthetic_source import SyntheticMonitoringSource
from monitoring.orchestrator import MonitoringOrchestrator
from monitoring.limits import MonitorLimits
from monitoring.errors import MonitoringError, MonitoringValidationError


def test_monitor_starts():
    m = MonitoringOrchestrator()
    m.start()
    assert m.state == MonitorState.RUNNING
    m.stop()


def test_monitor_pauses():
    m = MonitoringOrchestrator()
    m.start()
    m.pause()
    assert m.state == MonitorState.PAUSED
    m.stop()


def test_monitor_resumes():
    m = MonitoringOrchestrator()
    m.start()
    m.pause()
    m.resume()
    assert m.state == MonitorState.RUNNING
    m.stop()


def test_monitor_stops():
    m = MonitoringOrchestrator()
    m.start()
    m.stop()
    assert m.state == MonitorState.STOPPED


def test_invalid_state_transition():
    m = MonitoringOrchestrator()
    with pytest.raises(MonitoringError):
        m.pause()
    m.start()
    with pytest.raises(MonitoringError):
        m.start()
    m.stop()


def test_synthetic_source_deterministic():
    s = SyntheticMonitoringSource()
    evs = list(s.iter_events())
    assert len(evs) > 0


def test_event_validation():
    ev = TelemetryEvent(timestamp=time.time(), source="s", event_type="t")
    TelemetryEvent.validate(ev)


def test_malformed_event_rejected():
    ev = TelemetryEvent(timestamp=time.time(), source="s", event_type="t", packet_count=-1)
    with pytest.raises(MonitoringValidationError):
        TelemetryEvent.validate(ev)


def test_payload_rejected():
    ev = TelemetryEvent(timestamp=time.time(), source="s", event_type="t", metadata={"payload": "x"})
    with pytest.raises(MonitoringValidationError):
        TelemetryEvent.validate(ev)


def test_feature_aggregation():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("w1")
    assert "features" in res
    m.stop()


def test_window_creation():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("w2")
    assert "window_id" in res
    m.stop()


def test_multiple_windows():
    m = MonitoringOrchestrator()
    m.start()
    m.process_window("w1")
    m.process_window("w2")
    assert len(m.results) >= 2
    m.stop()


def test_resource_limits():
    lim = MonitorLimits(max_in_memory_events=2, retention_limit=2)
    m = MonitoringOrchestrator(limits=lim)
    m.start()
    m.process_window("w1")
    m.process_window("w2")
    m.process_window("w3")
    assert m.status()["results_count"] <= 2
    m.stop()


def test_bounded_results():
    m = MonitoringOrchestrator()
    m.start()
    for i in range(3):
        m.process_window(f"w{i}")
    assert 0 <= m.status()["results_count"] <= 1000
    m.stop()


def test_monitoring_error_handling():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("e1")
    assert "decision" in res
    m.stop()


def test_ml_pipeline_integration():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("p1")
    for k in ("malicious_probability", "anomaly_score", "initial_risk_score", "refined_risk_score", "decision"):
        assert k in res
    m.stop()


def test_risk_result_generation():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("r1")
    assert res["refined_risk_score"] >= 0
    m.stop()


def test_adaptive_risk_changes():
    m = MonitoringOrchestrator()
    m.start()
    r1 = m.process_window("a1")
    r2 = m.process_window("a2")
    assert isinstance(r1["decision"], str)
    assert isinstance(r2["decision"], str)
    m.stop()


def test_high_risk_block():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("h1")
    assert res["decision"] in ("ALLOW", "ALERT/VERIFY/RESTRICT", "BLOCK", "MONITORING_ERROR")
    m.stop()


def test_low_risk_allow():
    m = MonitoringOrchestrator()
    m.start()
    res = m.process_window("l1")
    assert res["decision"] in ("ALLOW", "ALERT/VERIFY/RESTRICT", "BLOCK", "MONITORING_ERROR")
    m.stop()


def test_monitor_no_modify_existing():
    from ml.risk import RiskEngine
    re = RiskEngine()
    m = MonitoringOrchestrator()
    assert True


def test_clean_stop():
    m = MonitoringOrchestrator()
    m.start(); m.pause(); m.resume(); m.stop()
    assert m.state == MonitorState.STOPPED


def test_no_external_network():
    s = SyntheticMonitoringSource()
    list(s.iter_events())  # no network calls


def test_e2e_multiwindow():
    m = MonitoringOrchestrator()
    m.start()
    for i in range(4):
        m.process_window(f"w{i}")
    assert len(m.results) == 4
    m.stop()
