"""Incident Timeline tests (Step 3) for the read-only monitoring view.

The timeline merges the already-stored monitoring windows and post-ALLOW
behaviour alerts into one chronological (oldest-first) list. These tests are
fully self-contained: they seed the in-memory stores directly and never run the
real analysis pipeline, load model artifacts or start the monitor, so they are
fast and deterministic.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import activity_tracking_service as ats
from backend.app.services import monitoring_service as ms
from monitoring.controlled_source import BASE_TIMESTAMP
from monitoring.events import TelemetryEvent

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def isolated_timeline_stores():
    """Empty the window / alert / activity / telemetry stores, then restore.

    Snapshots and restores the real stores so this test file cannot leak state
    into (or depend on) the other monitoring tests.
    """
    # Defensive: never let a window-producing monitor thread race the seeding.
    client.post("/api/v1/monitoring/stop")

    saved_results: List[Dict[str, Any]] = list(ms.MON.results)
    saved_events: List[TelemetryEvent] = list(ms.MON.events)
    saved_alerts: Dict[str, Dict[str, Any]] = dict(ats._ALERTS)
    saved_activities: Dict[str, Dict[str, Any]] = dict(ats._ACTIVITIES)

    ms.MON.results[:] = []
    ms.MON.events[:] = []
    ats._ALERTS.clear()
    ats._ACTIVITIES.clear()

    try:
        yield
    finally:
        ms.MON.results[:] = saved_results
        ms.MON.events[:] = saved_events
        ats._ALERTS.clear()
        ats._ALERTS.update(saved_alerts)
        ats._ACTIVITIES.clear()
        ats._ACTIVITIES.update(saved_activities)


def _window(
    window_id: str,
    timestamp: float,
    *,
    risk_category: str = "LOW",
    risk_score: float = 10.0,
    detection_status: str = "NORMAL",
    activity_id: str | None = None,
    scenario: str = "TEST",
    **extra: Any,
) -> Dict[str, Any]:
    """Append one monitoring window record to the store."""
    win: Dict[str, Any] = {
        "timestamp": timestamp,
        "window_id": window_id,
        "monitoring_state": "RUNNING",
        "source_scenario": scenario,
        "activity_id": activity_id,
        "detection_status": detection_status,
        "risk_category": risk_category,
        "refined_risk_score": risk_score,
        "decision": "ALLOW",
    }
    win.update(extra)
    ms.MON.results.append(win)
    return win


def _alert(
    alert_id: str,
    created_at: float,
    *,
    window_id: str,
    severity: str = "MEDIUM",
    risk_score: float = 56.9,
    detection_status: str = "SUSPICIOUS",
    activity_id: str = "ACT-1",
    active: bool = True,
    **extra: Any,
) -> Dict[str, Any]:
    """Insert one behaviour-change alert record into the alert store."""
    record: Dict[str, Any] = {
        "alert_id": alert_id,
        "activity_id": activity_id,
        "created_at": created_at,
        "severity": severity,
        "detection_status": detection_status,
        "window_id": window_id,
        "current": {"risk_score": risk_score, "risk_category": severity},
        "active": active,
    }
    record.update(extra)
    ats._ALERTS[alert_id] = record
    return record


# --------------------------------------------------------------------------
# 1. Windows + alerts merge in ascending timestamp order
# --------------------------------------------------------------------------


def test_timeline_merges_windows_and_alerts_in_ascending_order(isolated_timeline_stores):
    _window("w-late", 300.0, risk_category="HIGH", risk_score=91.3, detection_status="KNOWN ATTACK")
    _window("w-early", 100.0)
    _alert("alert-mid", 200.0, window_id="w-early")

    result = ms.incident_timeline()

    timestamps = [entry["timestamp"] for entry in result["entries"]]
    assert timestamps == sorted(timestamps) == [100.0, 200.0, 300.0]
    assert [entry["entry_type"] for entry in result["entries"]] == ["WINDOW", "ALERT", "WINDOW"]
    assert [entry["window_id"] for entry in result["entries"]] == ["w-early", "w-early", "w-late"]

    alert_entry = result["entries"][1]
    assert alert_entry["alert_id"] == "alert-mid"
    assert alert_entry["severity"] == "MEDIUM"
    assert alert_entry["risk_score"] == 56.9
    assert alert_entry["detection_status"] == "SUSPICIOUS"
    assert alert_entry["list_status"] == "ACTIVE"

    window_entry = result["entries"][2]
    assert window_entry["severity"] == "HIGH"
    assert window_entry["risk_score"] == 91.3
    assert window_entry["detection_status"] == "KNOWN ATTACK"
    assert window_entry["list_status"] == "ACTIVE"
    assert window_entry["user_action"] is None


# --------------------------------------------------------------------------
# 2. Empty stores return an empty result
# --------------------------------------------------------------------------


def test_timeline_empty_stores_return_empty_result(isolated_timeline_stores):
    result = ms.incident_timeline()
    assert result == {"entries": [], "count": 0, "truncated": False, "limit": 200}


# --------------------------------------------------------------------------
# 3. The requested limit is respected
# --------------------------------------------------------------------------


def test_timeline_respects_requested_limit(isolated_timeline_stores):
    for i in range(5):
        _window(f"w-{i}", 100.0 + i)

    limited = ms.incident_timeline(limit=3)
    assert limited["limit"] == 3
    assert limited["count"] == 3
    assert len(limited["entries"]) == 3
    # The most recent entries are kept, still oldest-first.
    assert [entry["window_id"] for entry in limited["entries"]] == ["w-2", "w-3", "w-4"]

    wide = ms.incident_timeline(limit=10)
    assert wide["limit"] == 10
    assert wide["count"] == 5
    assert wide["truncated"] is False

    # Oversized limits are clamped to the module maximum.
    clamped = ms.incident_timeline(limit=99999)
    assert clamped["limit"] == ms.TIMELINE_MAX_LIMIT

    # Invalid / non-positive limits fall back to the default.
    assert ms.incident_timeline(limit=0)["limit"] == ms.TIMELINE_DEFAULT_LIMIT
    assert ms.incident_timeline(limit="not-a-number")["limit"] == ms.TIMELINE_DEFAULT_LIMIT


# --------------------------------------------------------------------------
# 4. Truncation is reported correctly when entries exceed the limit
# --------------------------------------------------------------------------


def test_timeline_reports_truncation_and_drops_oldest(isolated_timeline_stores):
    for i in range(4):
        _window(f"w-{i}", 100.0 + i)

    result = ms.incident_timeline(limit=2)

    assert result["truncated"] is True
    assert result["count"] == 2
    assert [entry["window_id"] for entry in result["entries"]] == ["w-2", "w-3"]


def test_timeline_not_truncated_when_within_limit(isolated_timeline_stores):
    _window("w-1", 100.0)
    _alert("alert-1", 200.0, window_id="w-1")

    result = ms.incident_timeline(limit=2)

    assert result["truncated"] is False
    assert result["count"] == 2


# --------------------------------------------------------------------------
# 5. Raw telemetry events are excluded
# --------------------------------------------------------------------------


def test_timeline_excludes_raw_telemetry_events(isolated_timeline_stores):
    _window("w-1", 100.0)
    # Raw telemetry events carry a fixed synthetic epoch. The timeline must not
    # surface them even though they are stored in the orchestrator.
    ms.MON.events[:] = [
        TelemetryEvent(timestamp=BASE_TIMESTAMP + i, source="controlled-demo", event_type="FLOW")
        for i in range(3)
    ]

    result = ms.incident_timeline()

    assert result["count"] == 1
    assert {entry["entry_type"] for entry in result["entries"]} == {"WINDOW"}
    assert all(entry["timestamp"] != BASE_TIMESTAMP for entry in result["entries"])
    # The raw events are still present in the orchestrator (only excluded here).
    assert len(ms.MON.events) == 3


# --------------------------------------------------------------------------
# 6. Reading the timeline does not mutate user-review state
# --------------------------------------------------------------------------


def test_reading_timeline_does_not_mutate_user_review(isolated_timeline_stores):
    plain = _window("w-plain", 100.0)
    reviewed = _window("w-reviewed", 200.0)
    reviewed["user_review"] = {
        "list_status": "BLOCKED",
        "user_action": "BLOCK",
        "verification_count": 1,
        "verification_risk": "HIGH",
        "verification_risk_score": 91.3,
    }
    before = copy.deepcopy(reviewed["user_review"])

    first = ms.incident_timeline()

    # A window with no review must not gain one just by being read.
    assert "user_review" not in plain
    # An existing review must be byte-for-byte unchanged.
    assert reviewed["user_review"] == before

    # The timeline still reflects the review without altering it.
    entry = next(e for e in first["entries"] if e["window_id"] == "w-reviewed")
    assert entry["severity"] == "HIGH"
    assert entry["risk_score"] == 91.3
    assert entry["user_action"] == "BLOCK"
    assert entry["list_status"] == "BLOCKED"
    assert reviewed["user_review"] == before

    # A second read is idempotent and still non-mutating.
    ms.incident_timeline()
    assert "user_review" not in plain
    assert reviewed["user_review"] == before


# --------------------------------------------------------------------------
# Endpoint wiring: GET /api/v1/monitoring/timeline
# --------------------------------------------------------------------------


def test_timeline_endpoint_default_shape(isolated_timeline_stores):
    _window("w-1", 100.0)

    response = client.get("/api/v1/monitoring/timeline")
    assert response.status_code == 200, response.text

    body = response.json()
    assert set(body) == {"entries", "count", "truncated", "limit"}
    assert body["limit"] == 200
    assert body["count"] == 1
    assert body["truncated"] is False

    entry = body["entries"][0]
    for key in (
        "entry_type",
        "timestamp",
        "window_id",
        "alert_id",
        "scenario",
        "activity_id",
        "severity",
        "risk_score",
        "detection_status",
        "user_action",
        "list_status",
    ):
        assert key in entry, key


def test_timeline_endpoint_respects_limit_query_param(isolated_timeline_stores):
    for i in range(3):
        _window(f"w-{i}", 100.0 + i)

    response = client.get("/api/v1/monitoring/timeline?limit=2")
    assert response.status_code == 200, response.text

    body = response.json()
    assert body["limit"] == 2
    assert body["count"] == 2
    assert body["truncated"] is True
    assert [entry["window_id"] for entry in body["entries"]] == ["w-1", "w-2"]
