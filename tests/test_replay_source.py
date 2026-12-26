"""Priority 3 focused tests: safe metadata replay source and monitoring wiring.

All writable test files are created under temporary directories. No packet
capture, dataset loading, inference, training or production writes are used.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import monitoring_service as ms
from monitoring import replay_source as rs
from monitoring.events import TelemetryEvent
from monitoring.orchestrator import MonitoringOrchestrator
from monitoring.state import MonitorState

client = TestClient(app, raise_server_exceptions=False)


def _event(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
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
    base.update(overrides)
    return base


def _stub_analysis(payload: Dict[str, Any]) -> Dict[str, Any]:
    events = payload.get("events") or []
    return {
        "classification": "BENIGN",
        "malicious_probability": 0.05,
        "anomaly_score": 0.01,
        "initial_risk_score": 10.0,
        "initial_risk_category": "LOW",
        "refined_risk_score": 12.0,
        "risk_category": "LOW",
        "detection_status": "NORMAL",
        "decision": "ALLOW",
        "behaviour_deviation_score": 2.0,
        "behaviour_category": "LOW",
        "behaviour_features": {"event_count": float(len(events))},
        "behaviour_feature_deviations": {},
        "behaviour_top_contributors": [],
        "behavioural_adjustment": 0.0,
        "reasons": ["replay test stub"],
        "decision_trace": {"decision": "ALLOW", "risk_category": "LOW"},
        "feature_availability": {"total": 41},
    }


@pytest.fixture(autouse=True)
def isolate_replay(tmp_path, monkeypatch):
    root = tmp_path / "replay_fixtures"
    root.mkdir()
    monkeypatch.setattr(rs, "replay_dir", root)

    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    ms.tracking_reset()
    ms._SOURCE_TYPE = "controlled"
    ms._REPLAY_FILE = None
    ms._REPLAY_PROVENANCE = None
    yield root

    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    ms.tracking_reset()
    ms._SOURCE_TYPE = "controlled"
    ms._REPLAY_FILE = None
    ms._REPLAY_PROVENANCE = None


def _write_json(root, name: str, records: Any) -> None:
    (root / name).write_text(json.dumps(records), encoding="utf-8")


def test_valid_allowlisted_json_replay_events(isolate_replay):
    root = isolate_replay
    _write_json(
        root,
        "normal_metadata.json",
        [_event(), _event(timestamp=1700000000.1665, event_type="connection_closed")],
    )
    source = rs.ReplayMetadataSource("normal_metadata.json")
    assert source.source_type == "replay"
    assert source.label == "replay"
    assert source.scenario == "REPLAY"

    events = list(source.iter_events())
    assert len(events) == 2
    assert all(isinstance(event, TelemetryEvent) for event in events)
    assert all(event.source == "replay" for event in events)
    for event in events:
        TelemetryEvent.validate(event)
    assert source.provenance["source_type"] == "replay"
    assert source.provenance["file"] == "normal_metadata.json"
    assert source.provenance["format"] == "json"
    assert source.provenance["event_count"] == 2
    assert source.provenance["truncated"] is False
    # Deterministic replay: a second iteration yields the same events.
    assert [e.timestamp for e in source.iter_events()] == [e.timestamp for e in events]


def test_valid_allowlisted_jsonl_replay_events(isolate_replay):
    root = isolate_replay
    lines = "\n".join(
        json.dumps(_event(timestamp=1700000000.0 + i, event_type="data"))
        for i in range(3)
    )
    (root / "metadata_replay.jsonl").write_text(lines + "\n", encoding="utf-8")
    source = rs.ReplayMetadataSource("metadata_replay.jsonl")
    events = list(source.iter_events())
    assert len(events) == 3
    assert all(event.source == "replay" for event in events)
    assert source.provenance["file"] == "metadata_replay.jsonl"
    assert source.provenance["format"] == "jsonl"
    assert source.provenance["event_count"] == 3


def test_unknown_file_and_path_traversal_are_rejected(isolate_replay, tmp_path):
    root = isolate_replay
    _write_json(root, "normal_metadata.json", [_event()])
    _write_json(root, "secret.json", [_event()])
    _write_json(tmp_path, "outside.json", [_event()])

    for bad in (
        "secret.json",
        "outside.json",
        "../outside.json",
        "..\\outside.json",
        "../normal_metadata.json",
        "sub/normal_metadata.json",
        "/etc/passwd",
        "",
        None,
    ):
        with pytest.raises(rs.ReplaySourceError):
            rs.ReplayMetadataSource(bad)


def test_invalid_events_and_malformed_files_are_rejected(isolate_replay):
    root = isolate_replay
    bad_records = [
        _event(timestamp=-1.0),
        _event(timestamp="not-a-number"),
        _event(event_type=""),
        {k: v for k, v in _event().items() if k != "timestamp"},
        _event(packet_count=-1),
        _event(byte_count=-5),
        _event(connection_duration=-0.1),
        _event(source_port=-1),
        _event(failed_connection_count=-1),
        _event(metadata={"payload": "abc"}),
        _event(metadata={"nested": {"raw_payload": "abc"}}),
        {**_event(), "payload": "abc"},
        "not-an-object",
        [],
    ]
    for index, record in enumerate(bad_records):
        _write_json(root, "normal_metadata.json", [record])
        with pytest.raises(rs.ReplaySourceError):
            rs.ReplayMetadataSource("normal_metadata.json")

    # Malformed JSON file.
    (root / "normal_metadata.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(rs.ReplaySourceError):
        rs.ReplayMetadataSource("normal_metadata.json")

    # Malformed JSONL line.
    (root / "metadata_replay.jsonl").write_text(
        json.dumps(_event()) + "\n{broken\n", encoding="utf-8"
    )
    with pytest.raises(rs.ReplaySourceError):
        rs.ReplayMetadataSource("metadata_replay.jsonl")

    # Empty file is rejected.
    _write_json(root, "normal_metadata.json", [])
    with pytest.raises(rs.ReplaySourceError):
        rs.ReplayMetadataSource("normal_metadata.json")


def test_event_limit_is_five_per_window(isolate_replay, monkeypatch):
    root = isolate_replay
    records = [
        _event(timestamp=1700000000.0 + i, event_type="data") for i in range(7)
    ]
    _write_json(root, "normal_metadata.json", records)
    source = rs.ReplayMetadataSource("normal_metadata.json")
    events = list(source.iter_events())
    assert len(events) == 5
    assert source.provenance["event_count"] == 5
    assert source.provenance["total_records"] == 7
    assert source.provenance["truncated"] is True
    assert source.provenance["max_events_per_window"] == 5

    # Wiring through the existing orchestrator also keeps the 5-event window cap.
    monkeypatch.setattr(ms, "analyze_window", _stub_analysis)
    ms.MON.start()
    ms.MON.source = source
    result = ms.MON.process_window(window_id="w-replay-limit")
    assert result["source_scenario"] == "REPLAY"
    assert result["activity_id"] == source.activity_id
    assert len(ms._WINDOW_PAYLOADS["w-replay-limit"]["events"]) == 5


def test_replay_source_selection_status_and_window_processing(
    isolate_replay, monkeypatch
):
    root = isolate_replay
    _write_json(root, "normal_metadata.json", [_event(), _event(timestamp=1700000001.0)])
    captured: Dict[str, Any] = {}

    def stub(payload):
        captured["events"] = payload.get("events") or []
        return _stub_analysis(payload)

    monkeypatch.setattr(ms, "analyze_window", stub)

    selected = client.post(
        "/api/v1/monitoring/source",
        json={"source_type": "replay", "replay_file": "normal_metadata.json"},
    )
    assert selected.status_code == 200, selected.text
    assert selected.json()["source_type"] == "replay"
    assert selected.json()["source"]["type"] == "replay"

    status = client.get("/api/v1/monitoring/status").json()
    assert status["source"]["type"] == "replay"
    assert status["source"]["label"] == "replay"
    assert status["source_type"] == "replay"
    replay_info = status["source"]["replay"]
    assert replay_info["source_type"] == "replay"
    assert replay_info["file"] == "normal_metadata.json"
    assert replay_info["format"] == "json"
    assert replay_info["event_count"] == 2
    assert "normal_metadata.json" in status["source"]["available_replay_files"]

    # Process one manual window through the selected replay source.
    ms.MON.start()
    try:
        processed = client.post(
            "/api/v1/monitoring/process", json={"scenario": "NORMAL"}
        )
    finally:
        ms.MON.stop()
    assert processed.status_code == 200, processed.text
    body = processed.json()
    assert body["source_scenario"] == "REPLAY"
    assert len(captured["events"]) == 2
    assert all(event["source"] == "replay" for event in captured["events"])
    assert body["window_id"] in ms._WINDOW_PAYLOADS


def test_replay_selection_rejects_unknown_or_traversal_file(isolate_replay):
    root = isolate_replay
    _write_json(root, "normal_metadata.json", [_event()])
    _write_json(root, "secret.json", [_event()])

    for bad in ("secret.json", "../secret.json", "..\\secret.json", "/etc/passwd"):
        res = client.post(
            "/api/v1/monitoring/source",
            json={"source_type": "replay", "replay_file": bad},
        )
        assert res.status_code == 400, (bad, res.text)
        assert "allowlisted" in res.json()["detail"]
    assert client.get("/api/v1/monitoring/status").json()["source_type"] == "controlled"


def test_controlled_source_compatibility_and_default_status(
    isolate_replay, monkeypatch
):
    root = isolate_replay
    status = client.get("/api/v1/monitoring/status").json()
    assert status["source"]["type"] == "controlled"
    assert status["source"]["replay"] is None
    assert status["source_type"] == "controlled"

    # Existing controlled scenarios still work after wiring the replay source.
    captured: Dict[str, Any] = {}

    def stub(payload):
        captured["scenario"] = getattr(ms.MON.source, "scenario", None)
        captured["events"] = payload.get("events") or []
        return _stub_analysis(payload)

    monkeypatch.setattr(ms, "analyze_window", stub)
    switch = client.post(
        "/api/v1/monitoring/source", json={"source_type": "controlled"}
    )
    assert switch.status_code == 200, switch.text
    assert switch.json()["source"]["type"] == "controlled"

    ms.MON.start()
    try:
        processed = client.post(
            "/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"}
        )
    finally:
        ms.MON.stop()
    assert processed.status_code == 200, processed.text
    assert captured["scenario"] == "SUSPICIOUS"
    assert captured["events"]
    assert processed.json()["source_scenario"] == "SUSPICIOUS"


def test_source_change_is_rejected_while_monitoring_runs(isolate_replay):
    status = client.get("/api/v1/monitoring/status").json()
    assert status["state"] == "STOPPED"
    ms.MON.state = MonitorState.RUNNING
    try:
        res = client.post(
            "/api/v1/monitoring/source",
            json={"source_type": "controlled"},
        )
    finally:
        ms.MON.state = MonitorState.STOPPED
    assert res.status_code == 400
    assert "stop monitoring" in res.json()["detail"]


def test_bundled_replay_fixture_is_valid(monkeypatch):
    monkeypatch.setattr(rs, "replay_dir", rs.DEFAULT_REPLAY_DIR)
    source = rs.ReplayMetadataSource(rs.DEFAULT_REPLAY_FILE)
    events = list(source.iter_events())
    assert 1 <= len(events) <= rs.MAX_EVENTS_PER_WINDOW
    assert all(event.source == "replay" for event in events)
    assert source.provenance["file"] == rs.DEFAULT_REPLAY_FILE
