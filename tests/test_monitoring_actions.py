"""User-decision workflow tests (Phase 15) for the monitoring review API.

Covers the ACTION representation shown in the monitoring table
(LOW / MEDIUM / BLOCK), the Behaviour Analysis Report contract, the
action/risk validation matrix, the single-verification rule, decision
trace preservation and the guarantee that monitoring keeps running after
a user decision.

The workflow tests deliberately isolate the *decision* logic from the ML
artifacts by stubbing ``monitoring_service.analyze_window`` (the same
function the pipeline uses); one end-to-end test exercises the real
pipeline and is skipped when trained artifacts are absent.
"""

from __future__ import annotations

import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import monitoring_service as ms

client = TestClient(app, raise_server_exceptions=False)

RF_PATH = Path("data/models/known_threat_binary_rf.pkl")
AE_PATH = Path("data/models/gcae_unknown_anomaly.pt")
META_PATH = Path("data/processed/preprocessing_metadata.json")
SCALER_PATH = Path("data/processed/scaler.pkl")
ML_READY = (
    RF_PATH.exists() and AE_PATH.exists() and META_PATH.exists() and SCALER_PATH.exists()
)
requires_ml = pytest.mark.skipif(
    not ML_READY,
    reason="trained Phase 3/4 artifacts missing - regenerate via the training pipeline",
)

DECISIONS = {"LOW": "ALLOW", "MEDIUM": "ALERT/VERIFY/RESTRICT", "HIGH": "BLOCK"}


def _analysis(risk_category: str, score: float) -> Dict[str, Any]:
    return {
        "malicious_probability": 0.42 if risk_category == "MEDIUM" else 0.05,
        "classification": "BENIGN",
        "anomaly_score": 0.24,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": risk_category,
        "missing_feature_count": 0,
        "behaviour_deviation_score": 30.0,
        "behaviour_category": risk_category,
        "behaviour_top_contributors": [
            {"feature": "connection_count", "contribution": 1.4}
        ],
        "behaviour_features": {"connection_count": 12.0, "data_volume": 4096.0},
        "behaviour_feature_deviations": {
            "connection_count": {
                "current_value": 12.0,
                "baseline_mean": 5.0,
                "absolute_difference": 7.0,
                "normalized_deviation": 2.1,
            },
            "data_volume": {
                "current_value": 4096.0,
                "baseline_mean": 512.0,
                "absolute_difference": 3584.0,
                "normalized_deviation": 1.3,
            },
        },
        "behavioural_adjustment": 6.9,
        "refined_risk_score": score,
        "risk_category": risk_category,
        "decision": DECISIONS[risk_category],
        "reasons": ["behaviour deviation above the normal baseline"],
        "decision_trace": {
            "initial_risk_score": score - 5.0,
            "behaviour_deviation_score": 30.0,
            "behavioural_adjustment": 6.9,
            "refined_risk_score": score,
            "risk_category": risk_category,
            "decision": DECISIONS[risk_category],
            "reasons": ["behaviour deviation above the normal baseline"],
        },
        "feature_availability": {"total": 41},
    }


def _stable_verification_analysis(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic re-analysis: MEDIUM stays MEDIUM across a verification."""
    return _analysis("MEDIUM", 56.9)


@pytest.fixture
def verify_analysis(monkeypatch):
    monkeypatch.setattr(ms, "analyze_window", _stable_verification_analysis)
    return _stable_verification_analysis


def _seed_window(category: str, window_id: str, score: float) -> Dict[str, Any]:
    analysis = _analysis(category, score)
    win: Dict[str, Any] = {
        "timestamp": time.time(),
        "window_id": window_id,
        "monitoring_state": "RUNNING",
        "source_scenario": "TEST",
        "features": {},
        "top_contributors": analysis["behaviour_top_contributors"],
    }
    win.update(analysis)
    ms.MON.results.append(win)
    ms.remember_payload(
        {"window_id": window_id, "timestamp": win["timestamp"], "features": {}, "events": []}
    )
    return win


@pytest.fixture
def windows():
    """One fresh window per risk category, removed again after the test."""
    seeded = {
        "LOW": _seed_window("LOW", "ut-low", 21.2),
        "MEDIUM": _seed_window("MEDIUM", "ut-medium", 56.9),
        "HIGH": _seed_window("HIGH", "ut-high", 91.3),
    }
    yield seeded
    ids = {w["window_id"] for w in seeded.values()}
    ms.MON.results[:] = [r for r in ms.MON.results if r.get("window_id") not in ids]
    for wid in ids:
        ms._WINDOW_PAYLOADS.pop(wid, None)


@contextmanager
def running_monitor():
    client.post("/api/v1/monitoring/stop")
    client.post("/api/v1/monitoring/start")
    try:
        yield
    finally:
        client.post("/api/v1/monitoring/stop")


def _review(window_id: str) -> Dict[str, Any]:
    r = client.get(f"/api/v1/monitoring/review/{window_id}")
    assert r.status_code == 200, r.text
    return r.json()


def _act(window_id: str, action: str):
    return client.post(
        "/api/v1/monitoring/action", json={"window_id": window_id, "action": action}
    )


# --------------------------------------------------------------------------
# 1-3: ACTION representation per risk level
# --------------------------------------------------------------------------


def test_review_report_passes_anomaly_explanation_through():
    analysis = _analysis("MEDIUM", 56.9)
    explanation = {
        "feature_space": "model_scaled",
        "total_squared_error": 4.0,
        "top_contributors": [
            {
                "feature": "Duration",
                "input_value": 2.0,
                "reconstructed_value": 0.0,
                "squared_error": 4.0,
                "contribution": 1.0,
            }
        ],
        "disclaimer": "Anomaly is not proof of attack.",
    }
    analysis["anomaly_explanation"] = explanation
    win = {"window_id": "w-exp", "timestamp": 1.0, "risk_category": "MEDIUM"}
    report = ms.build_report(win, analysis)
    assert report["anomaly_explanation"] == explanation
    # Absent explanation stays an empty mapping (backward compatible shape).
    analysis.pop("anomaly_explanation")
    assert ms.build_report(win, analysis)["anomaly_explanation"] == {}


def test_low_action_representation(windows):
    report = _review("ut-low")
    assert report["risk_level"] == "LOW"
    assert report["allowed_actions"] == ["CLOSE"]
    assert report["recommendation"] == "CLOSE"
    for forbidden in ("ALLOW", "VERIFY", "BLOCK"):
        assert forbidden not in report["allowed_actions"]
    # Report contract: risk summary, behaviour evidence and decision trace.
    for key in (
        "risk_score",
        "malicious_probability",
        "anomaly_score",
        "behaviour_deviation",
        "behavioural_features",
        "baseline_comparison",
        "reasons",
        "decision_trace",
        "verification_count",
        "detection_status",
        "decision_state",
    ):
        assert key in report, key
    assert report["detection_status"] == "UNKNOWN"
    assert report["decision_state"] == "PENDING"
    assert report["verification_count"] == 0
    assert report["user_action"] is None


def test_medium_action_representation(windows):
    report = _review("ut-medium")
    assert report["risk_level"] == "MEDIUM"
    assert report["allowed_actions"] == ["ALLOW", "VERIFY", "BLOCK"]
    assert report["recommendation"] == "ALLOW / VERIFY / BLOCK"
    assert report["reasons"], "suspicious windows must explain the suspicion"
    assert report["baseline_comparison"], "baseline comparison must be published"
    assert report["decision_trace"]


def test_high_action_representation(windows):
    report = _review("ut-high")
    assert report["risk_level"] == "HIGH"
    assert report["allowed_actions"] == ["BLOCK"]
    assert report["recommendation"] == "BLOCK"
    assert "ALLOW" not in report["allowed_actions"]
    assert "VERIFY" not in report["allowed_actions"]
    assert report["suspicious_indicators"]
    assert report["decision_trace"]


# --------------------------------------------------------------------------
# 4-6: LOW rejects every user action
# --------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["ALLOW", "VERIFY", "BLOCK"])
def test_low_rejects_every_action(windows, action):
    r = _act("ut-low", action)
    assert r.status_code == 400
    assert "LOW" in r.json()["detail"]
    assert action in r.json()["detail"]
    assert windows["LOW"].get("user_decision") is None


# --------------------------------------------------------------------------
# 7-12: MEDIUM / HIGH action matrix
# --------------------------------------------------------------------------


def test_medium_allow_accepted(windows):
    r = _act("ut-medium", "ALLOW")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["message"] == "Activity allowed successfully."
    assert body["user_action"] == "ALLOW"
    assert body["list_status"] == "ALLOWED"
    assert body["removed_from_active"] is False
    assert body["decision_state"] == "USER_ALLOWED"
    assert body["status"] == "user-approved"
    assert windows["MEDIUM"]["user_decision"] == "ALLOW"
    assert windows["MEDIUM"]["user_approved"] is True


def test_medium_verify_accepted(windows, verify_analysis):
    r = _act("ut-medium", "VERIFY")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["action"] == "VERIFY"
    assert body["verification_count"] == 1
    assert body["analysis"]["risk_level"] == "MEDIUM"


def test_medium_block_accepted(windows):
    r = _act("ut-medium", "BLOCK")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["message"] == "Activity blocked. The record remains in the active monitoring list."
    assert body["status"] == "blocked"
    assert body["list_status"] == "BLOCKED"
    assert body["removed_from_active"] is False
    assert windows["MEDIUM"]["blocked_by_user"] is True
    assert windows["MEDIUM"]["user_decision"] == "BLOCK"


def test_high_block_accepted(windows):
    r = _act("ut-high", "BLOCK")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["message"] == "Activity blocked. The record remains in the active monitoring list."
    assert body["status"] == "blocked"
    assert body["list_status"] == "BLOCKED"
    assert body["removed_from_active"] is False
    assert body["user_action"] == "BLOCK"
    # Application-level enforcement only - never claims an OS/network block.
    assert "OS firewall" in body["notice"]
    assert "ACTIVE MONITORING" in body["notice"]
    assert windows["HIGH"]["blocked_by_user"] is True


def test_high_allow_rejected(windows):
    r = _act("ut-high", "ALLOW")
    assert r.status_code == 400
    assert "ALLOW" in r.json()["detail"]


def test_high_verify_rejected(windows):
    r = _act("ut-high", "VERIFY")
    assert r.status_code == 400
    assert "VERIFY" in r.json()["detail"]


# --------------------------------------------------------------------------
# 13-14: verification produces one updated analysis and cannot loop
# --------------------------------------------------------------------------


def test_verify_produces_updated_analysis(windows, verify_analysis):
    original = _review("ut-medium")
    r = _act("ut-medium", "VERIFY")
    assert r.status_code == 200, r.text
    body = r.json()

    updated = body["analysis"]
    assert updated["verification_count"] == 1
    assert updated["verified"] is True
    assert updated["risk_level"] == "MEDIUM"
    assert updated["decision_state"] == "VERIFIED"
    assert updated["allowed_actions"] == ["ALLOW", "VERIFY", "BLOCK"]
    assert updated["decision_trace"], "updated report must carry a decision trace"
    assert updated["reasons"]

    verification = updated["verification"]
    assert verification["original_risk"] == "MEDIUM"
    assert verification["verification_risk"] == "MEDIUM"
    assert verification["original_behaviour_deviation"] == original["behaviour_deviation"]
    assert verification["verified_behaviour_deviation"] == 30.0
    assert verification["user_action"] == "VERIFY"
    assert verification["timestamps"]["created_at"]
    assert verification["timestamps"]["verified_at"]
    assert verification["decision_trace"] == original["decision_trace"]


def test_verify_cannot_be_repeated_indefinitely(windows, verify_analysis):
    assert _act("ut-medium", "VERIFY").status_code == 200
    second = _act("ut-medium", "VERIFY")
    assert second.status_code == 400
    detail = second.json()["detail"]
    assert "already been verified" in detail or "maximum" in detail
    # Still exactly one verification recorded.
    assert _review("ut-medium")["verification_count"] == 1


def test_verify_endpoint_alias_and_limits(windows, verify_analysis):
    r = client.post("/api/v1/monitoring/verify", json={"window_id": "ut-medium"})
    assert r.status_code == 200, r.text
    assert r.json()["verification_count"] == 1

    again = client.post("/api/v1/monitoring/verify", json={"window_id": "ut-medium"})
    assert again.status_code == 400

    # The verify endpoint never accepts a non-VERIFY action.
    wrong = client.post(
        "/api/v1/monitoring/verify",
        json={"window_id": "ut-medium", "action": "ALLOW"},
    )
    assert wrong.status_code == 400

    # LOW + VERIFY is rejected before any analysis runs.
    low = client.post("/api/v1/monitoring/verify", json={"window_id": "ut-low"})
    assert low.status_code == 400


def test_verification_updates_effective_actions(windows, verify_analysis, monkeypatch):
    """If the re-analysis lands on HIGH, only BLOCK stays available."""

    def to_high(_payload):
        return _analysis("HIGH", 91.3)

    monkeypatch.setattr(ms, "analyze_window", to_high)
    r = _act("ut-medium", "VERIFY")
    assert r.status_code == 200
    assert r.json()["analysis"]["allowed_actions"] == ["BLOCK"]
    assert r.json()["risk_level"] == "HIGH"
    # ALLOW is now rejected because the verified risk is HIGH.
    assert _act("ut-medium", "ALLOW").status_code == 400
    assert _act("ut-medium", "BLOCK").status_code == 200


# --------------------------------------------------------------------------
# 15: invalid windows / actions
# --------------------------------------------------------------------------


def test_unknown_window_is_rejected():
    assert client.get("/api/v1/monitoring/review/no-such-window").status_code == 400
    r = _act("no-such-window", "ALLOW")
    assert r.status_code == 400
    assert "not found" in r.json()["detail"]
    empty = client.post(
        "/api/v1/monitoring/action", json={"window_id": "", "action": "ALLOW"}
    )
    assert empty.status_code == 400


def test_invalid_action_value_is_rejected(windows):
    r = _act("ut-medium", "DELETE")
    assert r.status_code == 400
    assert "invalid action" in r.json()["detail"]
    empty = _act("ut-medium", "")
    assert empty.status_code == 400
    missing = client.post("/api/v1/monitoring/action", json={"window_id": "ut-medium"})
    assert missing.status_code == 400


# --------------------------------------------------------------------------
# 16-17: decision trace and user action are preserved
# --------------------------------------------------------------------------


def test_decision_trace_is_preserved(windows, verify_analysis):
    original_trace = dict(windows["MEDIUM"]["decision_trace"])
    original_risk = windows["MEDIUM"]["risk_category"]

    assert _act("ut-medium", "VERIFY").status_code == 200
    assert _act("ut-medium", "ALLOW").status_code == 200

    stored = windows["MEDIUM"]["user_review"]
    assert stored["decision_trace"] == original_trace
    assert stored["original_risk"] == original_risk
    assert windows["MEDIUM"]["decision_trace"] == original_trace
    assert windows["MEDIUM"]["risk_category"] == original_risk

    report = _review("ut-medium")
    assert report["decision_trace"] == original_trace
    assert report["user_review"]["decision_trace"] == original_trace
    assert report["original_risk"] == original_risk


def test_user_action_is_preserved(windows, verify_analysis):
    assert _act("ut-medium", "VERIFY").status_code == 200
    assert _act("ut-medium", "ALLOW").status_code == 200

    report = _review("ut-medium")
    assert report["user_action"] == "ALLOW"
    assert report["status"] == "user-approved"
    assert report["verification_count"] == 1

    events = client.get("/api/v1/monitoring/events").json()["events"]
    stored = next(e for e in events if e["window_id"] == "ut-medium")
    assert stored["user_review"]["user_action"] == "ALLOW"
    assert stored["user_decision"] == "ALLOW"
    assert stored["user_approved"] is True


def test_high_block_is_recorded_on_the_window(windows):
    assert _act("ut-high", "BLOCK").status_code == 200
    report = _review("ut-high")
    assert report["user_action"] == "BLOCK"
    assert report["status"] == "blocked"
    assert windows["HIGH"]["user_decision_status"] == "blocked"


# --------------------------------------------------------------------------
# 18: monitoring stays active after a user decision
# --------------------------------------------------------------------------


def test_monitoring_remains_active_after_user_actions(windows, verify_analysis):
    with running_monitor():
        assert _act("ut-medium", "VERIFY").status_code == 200
        assert _act("ut-medium", "ALLOW").status_code == 200
        assert _act("ut-high", "BLOCK").status_code == 200
        status = client.get("/api/v1/monitoring/status").json()
        assert status["state"] == "RUNNING"
        events = client.get("/api/v1/monitoring/events")
        assert events.status_code == 200


@requires_ml
def test_monitoring_keeps_processing_windows_after_actions():
    with running_monitor():
        first = client.post("/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"})
        assert first.status_code == 200, first.text
        wid = first.json()["window_id"]

        report = _review(wid)
        assert report["risk_level"] == "MEDIUM"
        assert report["allowed_actions"] == ["ALLOW", "VERIFY", "BLOCK"]

        assert _act(wid, "VERIFY").status_code == 200
        assert _act(wid, "ALLOW").status_code == 200

        before = client.get("/api/v1/monitoring/status").json()
        assert before["state"] == "RUNNING"

        second = client.post("/api/v1/monitoring/process", json={"scenario": "NORMAL"})
        assert second.status_code == 200, second.text
        after = client.get("/api/v1/monitoring/status").json()
        assert after["results_count"] > before["results_count"]
        assert after["state"] == "RUNNING"


@requires_ml
def test_real_pipeline_windows_follow_the_action_rules():
    with running_monitor():
        expected = {
            "NORMAL": ("LOW", ["CLOSE"]),
            "SUSPICIOUS": ("MEDIUM", ["ALLOW", "VERIFY", "BLOCK"]),
            "HIGH_RISK": ("HIGH", ["BLOCK"]),
        }
        for scenario, (risk, actions) in expected.items():
            r = client.post("/api/v1/monitoring/process", json={"scenario": scenario})
            assert r.status_code == 200, (scenario, r.text)
            wid = r.json()["window_id"]
            report = _review(wid)
            assert report["risk_level"] == risk, scenario
            assert report["allowed_actions"] == actions, scenario
            assert report["decision_trace"], scenario
            assert report["baseline_comparison"], scenario

        # LOW windows take no user action through the API either.
        low_id = client.get("/api/v1/monitoring/events").json()["events"][-3]["window_id"]
        assert _act(low_id, "BLOCK").status_code == 400


# --------------------------------------------------------------------------
# 19-24: ACTIVE MONITORING vs SECURITY / MONITORING HISTORY
# --------------------------------------------------------------------------


def _active_ids():
    r = client.get("/api/v1/monitoring/active")
    assert r.status_code == 200, r.text
    return {w["window_id"] for w in r.json()["events"]}


def _history_ids():
    r = client.get("/api/v1/monitoring/history")
    assert r.status_code == 200, r.text
    return {w["window_id"] for w in r.json()["events"]}


def _window(window_id):
    return next(
        w for w in client.get("/api/v1/monitoring/events").json()["events"]
        if w["window_id"] == window_id
    )


def test_high_block_stays_in_active_and_is_marked_blocked(windows):
    assert _act("ut-high", "BLOCK").status_code == 200

    # BLOCK never removes the activity from ACTIVE MONITORING.
    assert "ut-high" in _active_ids()
    assert "ut-low" in _active_ids()
    assert "ut-medium" in _active_ids()

    # The same record carries the BLOCKED enforcement status in place.
    record = _window("ut-high")
    assert record["user_review"]["list_status"] == "BLOCKED"
    assert record["user_review"]["user_action"] == "BLOCK"
    assert record["user_decision"] == "BLOCK"
    assert record["blocked_by_user"] is True

    # The blocked record is also preserved in SECURITY HISTORY for audit.
    assert "ut-high" in _history_ids()


def test_medium_block_stays_in_active_and_is_marked_blocked(windows):
    assert _act("ut-medium", "BLOCK").status_code == 200
    assert "ut-medium" in _active_ids()
    record = _window("ut-medium")
    assert record["user_review"]["list_status"] == "BLOCKED"
    assert record["user_review"]["user_action"] == "BLOCK"


def test_block_preserves_original_analysis_without_removing_the_record(windows):
    original = _window("ut-medium")
    original_trace = dict(original["decision_trace"])
    original_risk = original["risk_category"]
    original_score = original["refined_risk_score"]
    original_anomaly = original["anomaly_score"]
    original_deviation = original["behaviour_deviation_score"]
    original_detection = original.get("detection_status")

    assert _act("ut-medium", "BLOCK").status_code == 200

    # Still active, and every original analysis field is preserved.
    assert "ut-medium" in _active_ids()
    after = _window("ut-medium")
    assert after["risk_category"] == original_risk
    assert after["refined_risk_score"] == original_score
    assert after["anomaly_score"] == original_anomaly
    assert after["behaviour_deviation_score"] == original_deviation
    assert after.get("detection_status") == original.get("detection_status")
    assert after["decision_trace"] == original_trace
    assert after["user_review"]["list_status"] == "BLOCKED"
    assert after["user_review"]["decision_trace"] == original_trace


def test_duplicate_block_is_rejected(windows):
    assert _act("ut-high", "BLOCK").status_code == 200

    again = _act("ut-high", "BLOCK")
    assert again.status_code == 400
    assert "already BLOCKED" in again.json()["detail"]

    # The record is still present, blocked exactly once.
    assert "ut-high" in _active_ids()
    record = _window("ut-high")
    assert record["user_review"]["list_status"] == "BLOCKED"


def test_medium_allow_remains_visible_with_allowed_state(windows):
    assert _act("ut-medium", "ALLOW").status_code == 200
    # ALLOWED items stay in the active list but visibly carry the decision.
    assert "ut-medium" in _active_ids()
    assert "ut-medium" not in _history_ids()
    record = _window("ut-medium")
    assert record["user_review"]["list_status"] == "ALLOWED"
    assert record["user_review"]["user_action"] == "ALLOW"
    assert record["user_decision"] == "ALLOW"
    assert record["user_approved"] is True


def test_verify_keeps_window_active(windows, verify_analysis):
    assert _act("ut-medium", "VERIFY").status_code == 200
    assert "ut-medium" in _active_ids()
    assert "ut-medium" not in _history_ids()
    record = _window("ut-medium")
    assert record["user_review"]["list_status"] == "VERIFIED"
    assert record["user_review"]["verification_count"] == 1
    assert "ut-low" in _active_ids()
    assert "ut-high" in _active_ids()


def test_low_remains_in_active_list(windows):
    # LOW requires no user intervention but stays in the active list.
    assert _act("ut-low", "BLOCK").status_code == 400
    assert "ut-low" in _active_ids()
    assert "ut-low" not in _history_ids()
    assert _history_ids() == set()


def test_events_feed_still_contains_blocked_windows(windows):
    assert _act("ut-high", "BLOCK").status_code == 200
    assert _act("ut-medium", "BLOCK").status_code == 200
    # Nothing is deleted from the stored results: /events is the audit feed.
    ids = {w["window_id"] for w in client.get("/api/v1/monitoring/events").json()["events"]}
    assert {"ut-low", "ut-medium", "ut-high"} <= ids
