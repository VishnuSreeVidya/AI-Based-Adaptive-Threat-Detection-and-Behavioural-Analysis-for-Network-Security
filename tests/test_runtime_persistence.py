"""Priority 1 focused tests: runtime persistence and restart recovery.

Exercises the atomic JSON snapshot store with stubbed analysis and stubbed
behaviour fixtures only. No real ML pipeline, dataset, sandbox scenario or
network monitoring is executed.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.app.main import _restore_runtime_state_on_startup, app
from backend.app.services import activity_tracking_service as tracker
from backend.app.services import monitoring_service as ms
from backend.app.services import runtime_state_store as store
from backend.app.services import sandbox_verification_service as svs
from backend.app.services import threat_service
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from monitoring import replay_source as rs
from monitoring.controlled_source import ControlledTelemetrySource
from monitoring.orchestrator import MonitoringOrchestrator
from monitoring.state import MonitorState

client = TestClient(app, raise_server_exceptions=False)

NORMAL_FEATURES = {"connection_count": 5.0, "data_volume": 100.0}
CHANGED_FEATURES = {"connection_count": 42.0, "data_volume": 8192.0}


def _analysis(
    category: str,
    score: float,
    decision: str,
    detection_status: str,
    features: Dict[str, float],
    classification: str = "BENIGN",
) -> Dict[str, Any]:
    return {
        "classification": classification,
        "malicious_probability": 0.9 if classification == "MALICIOUS" else 0.05,
        "anomaly_score": 0.25,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": category,
        "refined_risk_score": score,
        "risk_category": category,
        "detection_status": detection_status,
        "behaviour_deviation_score": 40.0 if category == "MEDIUM" else 5.0,
        "behaviour_category": category,
        "behaviour_features": dict(features),
        "behaviour_feature_deviations": {},
        "behaviour_top_contributors": [],
        "behavioural_adjustment": 0.0,
        "decision": decision,
        "reasons": ["controlled test reason"],
        "decision_trace": {"risk_category": category, "decision": decision},
    }


def _stub_analyze(_payload: Dict[str, Any]) -> Dict[str, Any]:
    scenario = str(getattr(ms.MON.source, "scenario", "NORMAL") or "NORMAL")
    if scenario == "SUSPICIOUS":
        return _analysis(
            "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", "SUSPICIOUS",
            CHANGED_FEATURES, classification="MALICIOUS",
        )
    if scenario == "HIGH_RISK":
        return _analysis(
            "HIGH", 91.3, "BLOCK", "KNOWN ATTACK",
            CHANGED_FEATURES, classification="MALICIOUS",
        )
    return _analysis("LOW", 21.2, "ALLOW", "NORMAL", NORMAL_FEATURES)


def _stub_behaviour(_request: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "behaviour_deviation_score": 18.64,
        "category": "LOW",
        "deviations": {
            "scenario_id": "NORMAL_BEHAVIOUR",
            "top_contributors": [{"feature": "file_count", "contribution": 1.0}],
            "feature_deviations": {
                "file_count": {
                    "baseline_mean": 1.6,
                    "current_value": 2.0,
                    "absolute_difference": 0.4,
                    "normalized_deviation": 0.25,
                }
            },
        },
    }


@pytest.fixture
def recovery_env(tmp_path, monkeypatch):
    ms._halt_auto_thread()
    ms.MON.stop()
    ms._SOURCE_TYPE = "controlled"
    ms._REPLAY_FILE = None
    ms._REPLAY_PROVENANCE = None
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    tracker.reset()
    store.reset_recovery_status()
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    threat_service._reset_kb_for_tests(kb)
    monkeypatch.setattr(ms, "analyze_window", _stub_analyze)
    monkeypatch.setattr(svs.behaviour_service, "analyze", _stub_behaviour)
    yield {"kb": kb, "path": store.state_path}
    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    tracker.reset()
    threat_service._reset_kb_for_tests(None)
    store.reset_recovery_status()
    ms._SOURCE_TYPE = "controlled"
    ms._REPLAY_FILE = None
    ms._REPLAY_PROVENANCE = None


def _write_replay_fixture(root):
    root.mkdir(parents=True, exist_ok=True)
    event = {
        "timestamp": 1700000000.0,
        "event_type": "data",
        "protocol": "HTTPS",
        "source_port": 51000,
        "destination_port": 443,
        "destination_identifier": "203.0.113.10:443",
        "packet_count": 1,
        "byte_count": 100,
        "connection_duration": 0.05,
        "connection_frequency": 1,
        "failed_connection_count": 0,
        "new_destination": 0,
        "metadata": {"replay_fixture": True},
    }
    (root / "normal_metadata.json").write_text(
        json.dumps([event]), encoding="utf-8"
    )


def _produce(scenario: str, activity_id: str, window_id: str) -> Dict[str, Any]:
    if ms.MON.state == MonitorState.STOPPED:
        ms.MON.state = MonitorState.RUNNING
    ms.MON.source = ControlledTelemetrySource(scenario, activity_id=activity_id)
    return ms.MON.process_window(window_id=window_id)


def _clear_in_memory() -> None:
    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    tracker.reset()


def test_save_clear_reload_restores_all_runtime_state(recovery_env):
    path = recovery_env["path"]
    _produce("NORMAL", "ACT-RESTART", "w-r-1")
    _produce("SUSPICIOUS", "ACT-RESTART", "w-r-2")
    alerts = tracker.alerts()
    assert len(alerts) == 1
    alert_id = alerts[0]["alert_id"]
    tracker.acknowledge_alert(alert_id, actor="analyst-a", note="checking")

    verified = ms.apply_action("w-r-2", "VERIFY")
    assert verified["verification_count"] == 1
    assert verified["list_status"] == "VERIFIED"

    evidence_out = svs.verify(window_id="w-r-2", scenario="NORMAL_BEHAVIOUR")
    evidence = evidence_out["evidence"]
    assert ms.events()[1]["sandbox_verification"] == evidence

    # An unverified MEDIUM window to prove restored payloads still work.
    _produce("SUSPICIOUS", "ACT-REVIEW", "w-r-3")

    assert ms.persist_runtime_state() is True
    assert path.exists()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == store.SCHEMA_VERSION
    assert raw["persistence"] == "json_snapshot"
    assert [w["window_id"] for w in raw["windows"]] == ["w-r-1", "w-r-2", "w-r-3"]
    assert set(raw["window_payloads"]) == {"w-r-1", "w-r-2", "w-r-3"}
    persisted_events = raw["window_payloads"]["w-r-1"]["events"]
    assert persisted_events
    safe_event_fields = {
        "timestamp", "connection_duration", "packet_count", "byte_count",
        "protocol", "event_type",
    }
    for event in persisted_events:
        assert set(event) <= safe_event_fields
        assert "destination_identifier" not in event
        assert "metadata" not in event
        assert "source_port" not in event

    original_payload = ms._WINDOW_PAYLOADS["w-r-1"]
    _clear_in_memory()
    # Simulate a previously RUNNING process before restart.
    ms.MON.state = MonitorState.RUNNING

    # Exercise the real backend startup hook.
    _restore_runtime_state_on_startup()
    recovery = store.recovery_status()
    assert recovery["restored"] is True
    assert recovery["status"] == "restored"
    assert recovery["monitoring_state"] == "STOPPED"
    assert recovery["windows"] == 3
    assert recovery["window_payloads"] == 3
    assert recovery["activities"] == 2
    assert recovery["alerts"] == 1
    assert ms.MON.state == MonitorState.STOPPED
    assert client.get("/api/v1/monitoring/status").json()["state"] == "STOPPED"

    windows = {w["window_id"]: w for w in ms.events()}
    assert list(windows) == ["w-r-1", "w-r-2", "w-r-3"]
    assert windows["w-r-2"]["user_review"]["list_status"] == "VERIFIED"
    assert windows["w-r-2"]["user_review"]["verification_count"] == 1
    assert windows["w-r-2"]["user_review"]["decision_state"] == "VERIFIED"
    assert windows["w-r-2"]["sandbox_verification"] == evidence

    restored_payload = ms._WINDOW_PAYLOADS["w-r-1"]
    assert restored_payload["window_id"] == "w-r-1"
    assert restored_payload["activity_id"] == "ACT-RESTART"
    assert restored_payload["timestamp"] == original_payload["timestamp"]
    assert restored_payload["features"] == original_payload["features"]
    assert [e["timestamp"] for e in restored_payload["events"]] == [
        e["timestamp"] for e in original_payload["events"]
    ]

    activities = {a["activity_id"]: a for a in tracker.activities()}
    assert activities["ACT-RESTART"]["observations"] == 2
    assert activities["ACT-RESTART"]["alert_count"] == 1
    detail = tracker.activity_detail("ACT-RESTART")
    assert detail["backtracking"]["observation_count"] == 2
    assert len(detail["observations"]) == 2
    assert detail["alerts"][0]["acknowledged"] is True
    assert detail["alerts"][0]["acknowledged_by"] == "analyst-a"
    assert any(
        entry["event"] == "ACKNOWLEDGED" for entry in detail["alerts"][0]["lifecycle"]
    )

    # The restored payload enables the existing single VERIFY path.
    after_restart = ms.apply_action("w-r-3", "VERIFY")
    assert after_restart["verification_count"] == 1
    assert path.exists()


def test_missing_snapshot_is_reported_without_error(recovery_env):
    result = store.restore_state()
    assert result["restored"] is False
    assert result["status"] == "no_snapshot"
    assert ms.MON.state == MonitorState.STOPPED
    body = client.get("/api/v1/monitoring/status").json()
    assert body["state"] == "STOPPED"
    assert body["runtime_state"]["recovery"]["restored"] is False
    assert body["runtime_state"]["recovery"]["status"] == "no_snapshot"


def test_malformed_and_unsupported_snapshots_are_handled_safely(recovery_env):
    path = recovery_env["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{this is not json", encoding="utf-8")

    seeded = {"window_id": "existing-window", "timestamp": 1.0}
    ms.MON.results.append(seeded)
    ms.MON.state = MonitorState.RUNNING

    result = store.restore_state()
    assert result["restored"] is False
    assert result["status"] == "error"
    assert ms.MON.state == MonitorState.STOPPED
    # A malformed snapshot never wipes already loaded in-memory state.
    assert ms.MON.results == [seeded]
    assert client.get("/api/v1/monitoring/status").json()["runtime_state"]["recovery"]["restored"] is False

    path.write_text(json.dumps({"schema_version": 999, "windows": []}), encoding="utf-8")
    unsupported = store.restore_state()
    assert unsupported["restored"] is False
    assert unsupported["status"] == "error"
    assert ms.MON.results == [seeded]

    path.write_text(json.dumps({"schema_version": 1, "windows": "bad"}), encoding="utf-8")
    wrong_shape = store.restore_state()
    assert wrong_shape["restored"] is False
    assert wrong_shape["status"] == "error"


def test_atomic_save_failure_preserves_previous_snapshot(recovery_env, monkeypatch):
    path = recovery_env["path"]
    _produce("NORMAL", "ACT-FAIL", "w-fail-1")
    assert ms.persist_runtime_state() is True
    previous = path.read_text(encoding="utf-8")

    _produce("SUSPICIOUS", "ACT-FAIL", "w-fail-2")

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(store.os, "replace", boom)
    with pytest.raises(store.RuntimeStateError):
        store.save_state()

    assert path.read_text(encoding="utf-8") == previous
    leftovers = [
        p.name for p in path.parent.iterdir()
        if p.name.startswith(f".{path.name}.") and p.name.endswith(".tmp")
    ]
    assert leftovers == []


def test_persistence_failure_does_not_break_review_or_alert_actions(
    recovery_env, monkeypatch
):
    _produce("SUSPICIOUS", "ACT-FAIL-ACTION", "w-action")
    alert_id = _produce_alert_for_failure_test()

    def boom(*_args, **_kwargs):
        raise store.RuntimeStateError("disk full")

    monkeypatch.setattr(store, "save_state", boom)
    out = ms.apply_action("w-action", "BLOCK")
    assert out["list_status"] == "BLOCKED"
    assert out["user_action"] == "BLOCK"
    acked = ms.acknowledge_alert(alert_id, actor="ui")
    assert acked["acknowledged"] is True


def _produce_alert_for_failure_test() -> str:
    if ms.MON.state == MonitorState.STOPPED:
        ms.MON.state = MonitorState.RUNNING
    ms.MON.source = ControlledTelemetrySource("NORMAL", activity_id="ACT-FAIL-ALERT")
    ms.MON.process_window(window_id="w-alert-1")
    ms.MON.source = ControlledTelemetrySource(
        "SUSPICIOUS", activity_id="ACT-FAIL-ALERT"
    )
    ms.MON.process_window(window_id="w-alert-2")
    return tracker.alerts()[0]["alert_id"]


def test_window_processing_persists_snapshot_to_configured_path(recovery_env):
    path = recovery_env["path"]
    ms.MON.start()
    result = ms.process_window("NORMAL")
    assert result["window_id"]
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert any(w["window_id"] == result["window_id"] for w in data["windows"])
    assert result["window_id"] in data["window_payloads"]


def test_replay_source_selection_persists_and_restores(
    recovery_env, tmp_path, monkeypatch
):
    replay_root = tmp_path / "replay_fixtures"
    _write_replay_fixture(replay_root)
    monkeypatch.setattr(rs, "replay_dir", replay_root)

    ms.MON.state = MonitorState.STOPPED
    selected = ms.set_source("replay", "normal_metadata.json")
    assert selected["source_type"] == "replay"

    ms.MON.state = MonitorState.RUNNING
    ms.MON.source = ms._source_for_window("NORMAL", activity_id="ACT-REPLAY")
    ms.MON.process_window(window_id="w-replay-1")
    assert ms.persist_runtime_state() is True

    data = json.loads(recovery_env["path"].read_text(encoding="utf-8"))
    assert data["source"] == {
        "source_type": "replay",
        "replay_file": "normal_metadata.json",
    }

    _clear_in_memory()
    ms._SOURCE_TYPE = "controlled"
    ms._REPLAY_FILE = None
    ms._REPLAY_PROVENANCE = None

    result = store.restore_state()
    assert result["restored"] is True
    assert result["source_type"] == "replay"
    assert result["source_fallback"] is False
    assert ms._SOURCE_TYPE == "replay"
    assert ms._REPLAY_FILE == "normal_metadata.json"
    source = ms.source_info()
    assert source["type"] == "replay"
    assert source["replay"]["file"] == "normal_metadata.json"
    assert ms.MON.state == MonitorState.STOPPED
    assert any(w["window_id"] == "w-replay-1" for w in ms.events())


def _write_basic_snapshot(path, **overrides):
    data = {
        "schema_version": 1,
        "persistence": "json_snapshot",
        "saved_at": 1.0,
        "monitoring_state": "RUNNING",
        "windows": [],
        "window_payloads": {},
        "activities": [],
        "alerts": [],
    }
    data.update(overrides)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_snapshot_without_source_restores_controlled_backward_compatible(
    recovery_env,
):
    _write_basic_snapshot(recovery_env["path"])
    result = store.restore_state()
    assert result["restored"] is True
    assert result["source_type"] == "controlled"
    assert result["source_fallback"] is False
    assert ms._SOURCE_TYPE == "controlled"
    assert ms._REPLAY_FILE is None
    assert ms._REPLAY_PROVENANCE is None
    assert ms.MON.state == MonitorState.STOPPED


def test_invalid_snapshot_replay_source_falls_back_to_controlled(recovery_env):
    _write_basic_snapshot(
        recovery_env["path"],
        source={"source_type": "replay", "replay_file": "not_allowlisted.json"},
    )
    result = store.restore_state()
    assert result["restored"] is True
    assert result["source_type"] == "controlled"
    assert result["source_fallback"] is True
    assert "replay source unavailable" in result["detail"]
    assert "using controlled source" in result["detail"]
    assert ms._SOURCE_TYPE == "controlled"
    assert ms._REPLAY_FILE is None
    assert ms._REPLAY_PROVENANCE is None
    assert ms.MON.state == MonitorState.STOPPED


def test_set_source_persists_immediately_without_processing_window(
    recovery_env, tmp_path, monkeypatch
):
    replay_root = tmp_path / "replay_fixtures"
    _write_replay_fixture(replay_root)
    monkeypatch.setattr(rs, "replay_dir", replay_root)

    ms.MON.state = MonitorState.STOPPED
    selected = ms.set_source("replay", "normal_metadata.json")
    assert selected["source_type"] == "replay"
    data = json.loads(recovery_env["path"].read_text(encoding="utf-8"))
    assert data["source"] == {
        "source_type": "replay",
        "replay_file": "normal_metadata.json",
    }

    switched = ms.set_source("controlled")
    assert switched["source_type"] == "controlled"
    data_after = json.loads(recovery_env["path"].read_text(encoding="utf-8"))
    assert data_after["source"] == {
        "source_type": "controlled",
        "replay_file": None,
    }


def test_boolean_schema_version_is_rejected(recovery_env):
    _produce("NORMAL", "ACT-BOOL", "w-bool-keep")
    path = recovery_env["path"]
    _write_basic_snapshot(path, schema_version=True)

    result = store.restore_state()
    assert result["restored"] is False
    assert result["status"] == "error"
    assert "schema_version" in result["detail"]
    assert [w["window_id"] for w in ms.events()] == ["w-bool-keep"]
    assert ms.MON.state == MonitorState.STOPPED


def test_malformed_activity_and_alert_required_fields_rejected(recovery_env):
    _produce("NORMAL", "ACT-REQ-KEEP", "w-req-keep")
    old_windows = [w["window_id"] for w in ms.events()]
    old_activities = [a["activity_id"] for a in tracker.activities()]
    path = recovery_env["path"]

    valid_snapshot = {
        "refined_risk_score": 10.0,
        "risk_category": "LOW",
        "decision": "ALLOW",
        "detection_status": "NORMAL",
        "behaviour_deviation_score": 2.0,
    }
    valid_activity = {
        "activity_id": "ACT-NEW",
        "first_seen": 1.0,
        "latest_observation": 1.0,
        "first_window_id": "w-new",
        "latest_window_id": "w-new",
        "observations": 1,
        "status": "ALLOWED",
        "phase": "MONITORED",
        "post_allow_eligible": True,
        "ever_escalated": False,
        "baseline_risk_score": 10.0,
        "baseline_features": {},
        "alert_ids": [],
        "active_alert_id": None,
        "last_alert_at": None,
        "initial": dict(valid_snapshot),
        "current": dict(valid_snapshot),
    }
    bad_cases = [
        {"activities": [{"activity_id": "ACT-MISSING"}]},
        {"activities": [{**valid_activity, "observations": True}]},
        {"activities": [{**valid_activity, "alert_ids": "not-a-list"}]},
        {"activities": [{**valid_activity, "current": {}}]},
        {"alerts": [{"alert_id": "a-1", "activity_id": "ACT-NEW"}]},
        {"alerts": [{"alert_id": "a-1", "activity_id": "ACT-NEW", "created_at": True, "current": {}}]},
        {"alerts": [{"alert_id": "a-1", "activity_id": "", "created_at": 1.0, "current": {}}]},
        {"alerts": [{"alert_id": "a-1", "activity_id": "ACT-NEW", "created_at": 1.0, "current": "bad"}]},
    ]
    for overrides in bad_cases:
        _write_basic_snapshot(path, **overrides)
        result = store.restore_state()
        assert result["restored"] is False, overrides
        assert result["status"] == "error", overrides
        assert [w["window_id"] for w in ms.events()] == old_windows
        assert [a["activity_id"] for a in tracker.activities()] == old_activities
        assert ms.MON.state == MonitorState.STOPPED


def test_malformed_nested_snapshot_preserves_existing_state(recovery_env):
    _produce("NORMAL", "ACT-KEEP", "w-keep")
    old_windows = [w["window_id"] for w in ms.events()]
    old_activities = [a["activity_id"] for a in tracker.activities()]
    path = recovery_env["path"]
    malformed_cases = [
        {"windows": [{"timestamp": 1.0}]},
        {"window_payloads": {"w-bad": "not-an-object"}},
        {"activities": [{"activity_id": ""}]},
        {"alerts": [{"activity_id": "ACT-KEEP"}]},
    ]
    for overrides in malformed_cases:
        _write_basic_snapshot(path, **overrides)
        result = store.restore_state()
        assert result["restored"] is False
        assert result["status"] == "error"
        assert [w["window_id"] for w in ms.events()] == old_windows
        assert [a["activity_id"] for a in tracker.activities()] == old_activities
        assert ms.MON.state == MonitorState.STOPPED


def test_failed_tracking_apply_rolls_back_monitoring_and_tracking(
    recovery_env, monkeypatch
):
    _produce("NORMAL", "ACT-ROLLBACK", "w-rollback-old")
    old_windows = [w["window_id"] for w in ms.events()]
    old_activities = [a["activity_id"] for a in tracker.activities()]
    _write_basic_snapshot(
        recovery_env["path"],
        source={"source_type": "controlled", "replay_file": None},
        windows=[{"window_id": "w-new"}],
    )

    real_apply = tracker.apply_prepared_runtime_snapshot
    calls = {"count": 0}

    def fail_first_apply(prepared):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("tracking apply failed")
        return real_apply(prepared)

    monkeypatch.setattr(tracker, "apply_prepared_runtime_snapshot", fail_first_apply)
    result = store.restore_state()
    assert result["restored"] is False
    assert result["status"] == "error"
    assert [w["window_id"] for w in ms.events()] == old_windows
    assert [a["activity_id"] for a in tracker.activities()] == old_activities
    assert ms.MON.state == MonitorState.STOPPED
