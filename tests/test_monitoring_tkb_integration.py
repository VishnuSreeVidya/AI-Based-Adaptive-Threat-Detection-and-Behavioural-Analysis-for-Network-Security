from __future__ import annotations

import time
from typing import Any, Dict

import pytest

from monitoring.orchestrator import MonitoringOrchestrator
from monitoring.state import MonitorState
from backend.app.services import monitoring_service as ms
from backend.app.services import threat_service
from backend.app.services.window_analysis_service import derive_detection_status
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState


def _reset_tkb(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    threat_service._reset_kb_for_tests(kb)
    return kb


def _reset_monitoring_state():
    # Isolate in-memory orchestrator state without starting the auto thread.
    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms._LAST_WINDOW_AT = 0.0
    ms._AUTO_FAILURE_LOGGED = False


def _eligible_result(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "malicious_probability": 0.8,
        "classification": "MALICIOUS",
        "anomaly_score": 0.7,
        "initial_risk_score": 70.0,
        "initial_risk_category": "HIGH",
        "missing_feature_count": 0,
        "behaviour_deviation_score": 60.0,
        "behaviour_category": "HIGH",
        "behaviour_top_contributors": [{"feature": "failed_connection_count", "deviation": 3.0}],
        "behavioural_adjustment": 10.0,
        "refined_risk_score": 88.0,
        "risk_category": "HIGH",
        "detection_status": "KNOWN ATTACK",
        "decision": "BLOCK",
        "reasons": ["known attack pattern"],
        "decision_trace": {"risk_category": "HIGH"},
        "feature_availability": {"total_contract_features": 41, "provided_feature_count": 41},
    }
    base.update(overrides)
    return base


def _benign_result(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "malicious_probability": 0.01,
        "classification": "BENIGN",
        "anomaly_score": 0.01,
        "initial_risk_score": 5.0,
        "initial_risk_category": "LOW",
        "missing_feature_count": 0,
        "behaviour_deviation_score": 2.0,
        "behaviour_category": "LOW",
        "behaviour_top_contributors": [],
        "behavioural_adjustment": 0.0,
        "refined_risk_score": 6.0,
        "risk_category": "LOW",
        "detection_status": "NORMAL",
        "decision": "ALLOW",
        "reasons": ["normal"],
        "decision_trace": {"risk_category": "LOW"},
        "feature_availability": {"total_contract_features": 41, "provided_feature_count": 41},
    }
    base.update(overrides)
    return base


@pytest.fixture(autouse=True)
def isolate_monitoring(tmp_path):
    _reset_monitoring_state()
    kb = _reset_tkb(tmp_path)
    # fresh orchestrator bound to the real analyzer under test
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    yield kb
    _reset_monitoring_state()
    threat_service._reset_kb_for_tests(None)


def test_eligible_successful_analysis_records_candidate(monkeypatch, tmp_path):
    kb = threat_service.get_kb()
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _eligible_result())

    res = ms._analyze_and_store({"window_id": "w-elig-1", "timestamp": 1700000000.0, "features": {}, "events": []})

    assert res["risk_category"] == "HIGH"
    assert "window:w-elig-1" in kb.candidates
    cand = kb.candidates["window:w-elig-1"]
    assert cand.status == VerificationState.ANOMALY
    assert cand.risk_scores["refined_risk_score"] == 88.0
    # persisted
    reloaded = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    assert "window:w-elig-1" in reloaded.candidates


def test_ineligible_benign_low_analysis_does_not_record_candidate(monkeypatch, tmp_path):
    kb = threat_service.get_kb()
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _benign_result())

    res = ms._analyze_and_store({"window_id": "w-clean-1", "timestamp": 1700000000.0, "features": {}, "events": []})

    assert res["risk_category"] == "LOW"
    assert kb.candidates == {}
    assert not (tmp_path / "tkb.json").exists()


def test_derive_detection_status_ignores_medium_behaviour_for_benign_low_allow():
    assert derive_detection_status(
        risk_category="LOW",
        classification="BENIGN",
        anomaly_score=0.005,
        anomaly_score_threshold=0.5,
        failed_connection_count=0,
        behaviour_category="MEDIUM",
        decision="ALLOW",
    ) == "NORMAL"


def test_derive_detection_status_preserves_existing_detection_rules():
    assert derive_detection_status(
        risk_category="MEDIUM",
        classification="BENIGN",
        anomaly_score=0.0,
        anomaly_score_threshold=0.5,
        behaviour_category="MEDIUM",
        decision="ALERT/VERIFY/RESTRICT",
    ) == "SUSPICIOUS"
    assert derive_detection_status(
        risk_category="HIGH",
        classification="MALICIOUS",
        anomaly_score=0.2,
        anomaly_score_threshold=0.5,
        failed_connection_count=4,
        behaviour_category="HIGH",
        decision="BLOCK",
    ) == "KNOWN ATTACK"
    assert derive_detection_status(
        risk_category="HIGH",
        classification="BENIGN",
        anomaly_score=0.9,
        anomaly_score_threshold=0.5,
        failed_connection_count=0,
        behaviour_category="LOW",
        decision="BLOCK",
    ) == "ANOMALOUS"
    # Anomaly and malicious classification still trigger SUSPICIOUS.
    assert derive_detection_status(
        risk_category="LOW",
        classification="BENIGN",
        anomaly_score=0.9,
        anomaly_score_threshold=0.5,
        behaviour_category="MEDIUM",
        decision="ALLOW",
    ) == "SUSPICIOUS"
    assert derive_detection_status(
        risk_category="LOW",
        classification="MALICIOUS",
        anomaly_score=0.0,
        anomaly_score_threshold=0.5,
        behaviour_category="MEDIUM",
        decision="ALLOW",
    ) == "SUSPICIOUS"
    # HIGH behaviour and MEDIUM behaviour without an ALLOW still count.
    assert derive_detection_status(
        risk_category="LOW",
        classification="BENIGN",
        anomaly_score=0.0,
        anomaly_score_threshold=0.5,
        behaviour_category="HIGH",
        decision="ALLOW",
    ) == "SUSPICIOUS"
    assert derive_detection_status(
        risk_category="LOW",
        classification="BENIGN",
        anomaly_score=0.0,
        anomaly_score_threshold=0.5,
        behaviour_category="MEDIUM",
        decision=None,
    ) == "SUSPICIOUS"
    # Strict anomaly threshold bound is preserved.
    assert derive_detection_status(
        risk_category="LOW",
        classification="BENIGN",
        anomaly_score=0.5,
        anomaly_score_threshold=0.5,
        behaviour_category="LOW",
        decision="ALLOW",
    ) == "NORMAL"


def test_normal_activity_with_medium_behaviour_but_low_risk_allow_is_not_candidate(monkeypatch, tmp_path):
    """Regression: NORMAL + MEDIUM behaviour score + LOW refined risk + ALLOW.

    derive_detection_status() now keeps a BENIGN/LOW/ALLOW window NORMAL even
    when behaviour is MEDIUM. A bare legacy SUSPICIOUS status alone must still
    not create a TKB candidate when the refined risk stays LOW and the decision
    stays ALLOW.
    """
    kb = threat_service.get_kb()
    normal_medium_behaviour = _benign_result(
        detection_status="SUSPICIOUS",
        classification="BENIGN",
        risk_category="LOW",
        refined_risk_score=20.5,
        initial_risk_score=20.5,
        initial_risk_category="LOW",
        behaviour_deviation_score=20.5,
        behaviour_category="MEDIUM",
        behavioural_adjustment=0.0,
        decision="ALLOW",
        reasons=["normal activity with moderate behaviour deviation"],
    )
    monkeypatch.setattr(ms, "analyze_window", lambda payload: normal_medium_behaviour)

    res = ms._analyze_and_store(
        {"window_id": "w-normal-medium", "timestamp": 1700000000.0, "features": {}, "events": []}
    )

    assert res["detection_status"] == "SUSPICIOUS"
    assert res["behaviour_category"] == "MEDIUM"
    assert res["risk_category"] == "LOW"
    assert res["decision"] == "ALLOW"
    assert kb.candidates == {}
    assert not (tmp_path / "tkb.json").exists()


def test_manual_and_auto_processing_use_common_integration_point_no_duplicate(monkeypatch, tmp_path):
    """Both manual process_window() and automatic _auto_process() go through MON.process_window -> _analyze_and_store."""
    kb = threat_service.get_kb()
    calls: list[tuple[str, str]] = []

    def fake_analyze(payload):
        calls.append((str(payload.get("window_id")), str(payload.get("activity_id"))))
        return _eligible_result()

    monkeypatch.setattr(ms, "analyze_window", fake_analyze)

    # Manual path (deterministic, no auto thread): start/stop only controls state; avoid auto thread by setting state directly.
    ms.MON.state = MonitorState.RUNNING
    manual_res = ms.process_window("NORMAL")
    assert manual_res["window_id"]
    # Manual path uses ACT-MANUAL-* (from _produce_window)
    assert manual_res.get("source_scenario") == "NORMAL"

    # Automatic path uses the same analyzer/integration point.
    ms._LAST_WINDOW_AT = 0.0
    ms._auto_process()

    # Both paths produced analyzed windows through the same analyzer.
    assert len(calls) == 2
    assert len(ms.MON.results) == 2

    # Distinct window IDs (manual and auto each create a window) -> distinct candidates, no duplicate record.
    manual_wid = ms.MON.results[0]["window_id"]
    auto_wid = ms.MON.results[1]["window_id"]
    assert manual_wid != auto_wid
    assert f"window:{manual_wid}" in kb.candidates
    assert f"window:{auto_wid}" in kb.candidates
    assert len(kb.candidates) == 2

    # Re-running the same window payload through the common point would be a duplicate upsert (deterministic ID),
    # proving dedupe; manual+auto produced separate windows so no duplicate.
    before = {k: v.observation_count for k, v in kb.candidates.items()}
    ms._analyze_and_store({"window_id": manual_wid, "timestamp": 1700000000.0, "features": {}, "events": []})
    assert len(kb.candidates) == 2
    assert kb.candidates[f"window:{manual_wid}"].observation_count == before[f"window:{manual_wid}"] + 1


def test_tkb_persistence_failure_does_not_break_monitoring_analysis(monkeypatch, tmp_path):
    kb = threat_service.get_kb()
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _eligible_result())

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(kb, "save", boom)

    res = ms._analyze_and_store({"window_id": "w-fail-1", "timestamp": 1700000000.0, "features": {}, "events": []})

    # Analysis result is preserved (analyze_window result is returned unchanged).
    assert res["risk_category"] == "HIGH"
    assert res["decision"] == "BLOCK"
    assert res["detection_status"] == "KNOWN ATTACK"
    assert res["refined_risk_score"] == 88.0


def test_tkb_service_exception_escape_does_not_break_monitoring_analysis(monkeypatch):
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _eligible_result())

    def boom(payload, result):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(threat_service, "record_window_candidate", boom)

    res = ms._analyze_and_store({"window_id": "w-fail-2", "timestamp": 1700000000.0, "features": {}, "events": []})

    # Analysis result is preserved even when the TKB service raises unexpectedly.
    assert res["risk_category"] == "HIGH"
    assert res["decision"] == "BLOCK"
    assert res["detection_status"] == "KNOWN ATTACK"


def test_failed_analysis_does_not_create_candidate(monkeypatch, tmp_path):
    kb = threat_service.get_kb()
    called = {"count": 0}

    def bad_analyze(payload):
        raise RuntimeError("analysis boom")

    def spy_record(payload, result):
        called["count"] += 1
        return None

    monkeypatch.setattr(ms, "analyze_window", bad_analyze)
    monkeypatch.setattr(threat_service, "record_window_candidate", spy_record)

    with pytest.raises(RuntimeError, match="analysis boom"):
        ms._analyze_and_store({"window_id": "w-bad", "timestamp": 1700000000.0, "features": {}, "events": []})

    assert called["count"] == 0
    assert kb.candidates == {}
    assert not (tmp_path / "tkb.json").exists()
