"""Core Idea 1 & 2 acceptance tests: known/unknown detection + post-ALLOW alerts.

These tests prove the two core ideas end to end:

CORE IDEA 1 - known and unknown attack detection
  * a known attack is detected through the existing Random Forest classifier;
  * an unfamiliar controlled pattern is flagged by the active anomaly detector;
  * an anomaly is NOT automatically treated as a verified attack.

CORE IDEA 2 - detect suspicious behaviour AFTER allowing activity
  * a normal activity is initially allowed;
  * later observations with the SAME activity id are correlated and re-analysed;
  * a meaningful behaviour change produces a visible alert after the ALLOW;
  * the original ALLOW analysis and the updated analysis are both preserved;
  * repeated observations / polling do not create duplicate alerts;
  * STOP prevents new processing but preserves results and alerts;
  * BLOCKED records stay visible.

Fast tracker tests need no ML artifacts. The end-to-end tests exercise the
real Phase 3/4/5/7/8 pipeline and are skipped when artifacts are absent.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import activity_tracking_service as tracker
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

DEMO = ms.DEMO_ACTIVITY_ID
NORMAL_FEATURES = {"connection_count": 5.0, "data_volume": 100.0}
CHANGED_FEATURES = {"connection_count": 42.0, "data_volume": 8192.0}


@pytest.fixture(autouse=True)
def clean_tracking():
    """Every test starts and ends with empty tracking state."""
    ms.tracking_reset()
    yield
    ms.tracking_reset()


def _analysis(
    category: str,
    score: float,
    decision: str,
    deviation: float,
    detection_status: str,
    features: Dict[str, float],
    anomaly_score: float = 0.2,
    malicious_probability: float = 0.2,
    classification: str = "BENIGN",
) -> Dict[str, Any]:
    return {
        "classification": classification,
        "malicious_probability": malicious_probability,
        "anomaly_score": anomaly_score,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": category,
        "refined_risk_score": score,
        "risk_category": category,
        "detection_status": detection_status,
        "behaviour_deviation_score": deviation,
        "behaviour_category": category,
        "behaviour_features": dict(features),
        "behaviour_feature_deviations": {},
        "behaviour_top_contributors": [],
        "behavioural_adjustment": 0.0,
        "decision": decision,
        "reasons": ["behaviour deviation above the normal baseline"],
        "decision_trace": {"risk_category": category, "decision": decision},
    }


def _observe(
    index: int,
    category: str,
    score: float,
    decision: str,
    deviation: float,
    detection_status: str,
    features: Dict[str, float],
    activity_id: str = "ACT-TEST-1",
    **kwargs: Any,
) -> Dict[str, Any]:
    payload = {
        "activity_id": activity_id,
        "window_id": f"w{index}",
        "timestamp": 1_700_000_000.0 + index,
    }
    return tracker.observe(
        payload,
        _analysis(category, score, decision, deviation, detection_status, features, **kwargs),
    )


# ---------------------------------------------------------------------------
# Core Idea 2 - tracker level (no ML required)
# ---------------------------------------------------------------------------


def test_normal_activity_is_initially_allowed_and_tracked():
    result = _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    assert result is not None
    activity = result["activity"]
    assert activity["status"] == "ALLOWED"
    assert activity["post_allow_eligible"] is True
    assert activity["observations"] == 1
    assert activity["alert_count"] == 0
    assert result["alert_created"] is False
    # The original analysis is preserved as historical evidence.
    assert activity["original_analysis"]["decision"] == "ALLOW"
    assert activity["original_analysis"]["risk_category"] == "LOW"


def test_subsequent_observations_trigger_reanalysis_tracking():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    # Same activity id, another normal observation.
    result = _observe(2, "LOW", 21.0, "ALLOW", 5.5, "NORMAL", NORMAL_FEATURES)
    assert result["activity"]["observations"] == 2
    assert result["activity"]["latest_window_id"] == "w2"


def test_meaningful_change_after_allow_creates_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    result = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    assert result["alert_created"] is True
    alert = result["alert"]
    assert alert is not None
    # Required alert fields.
    assert alert["activity_id"] == "ACT-TEST-1"
    assert alert["first_seen"] == 1_700_000_001.0
    assert alert["latest_observation"] == 1_700_000_002.0
    assert alert["previous"]["decision"] == "ALLOW"
    assert alert["previous"]["risk_score"] == pytest.approx(21.2)
    assert alert["current"]["decision"] == "ALERT/VERIFY/RESTRICT"
    assert alert["current"]["risk_score"] == pytest.approx(56.9)
    assert alert["current"]["anomaly_score"] >= 0
    assert alert["current"]["malicious_probability"] >= 0
    assert alert["behaviour_change"]["deviation_after"] == pytest.approx(34.0)
    assert alert["behaviour_change"]["feature_changes"], "feature changes must be explained"
    assert alert["explanation"]


def test_original_and_updated_analysis_are_both_preserved():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    result = _observe(
        2, "HIGH", 91.3, "BLOCK", 76.0, "KNOWN ATTACK", CHANGED_FEATURES,
        classification="MALICIOUS", malicious_probability=0.99, anomaly_score=1.0,
    )
    alert = result["alert"]
    assert alert["original_analysis"]["decision"] == "ALLOW"
    assert alert["original_analysis"]["risk_category"] == "LOW"
    assert alert["updated_analysis"]["decision"] == "BLOCK"
    assert alert["updated_analysis"]["risk_category"] == "HIGH"
    # The activity's immutable initial snapshot is also preserved.
    activity = result["activity"]
    assert activity["original_analysis"]["decision"] == "ALLOW"


def test_continuing_behaviour_change_does_not_duplicate_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    first = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    assert first["alert_created"] is True
    for i in range(3, 8):
        repeated = _observe(
            i, "MEDIUM", 57.0, "ALERT/VERIFY/RESTRICT", 35.0, "SUSPICIOUS", CHANGED_FEATURES
        )
        assert repeated["alert_created"] is False, "continuing change must be deduplicated"
        assert repeated["activity"]["alert_count"] == 1
    assert len(tracker.alerts()) == 1


def test_meaningful_escalation_creates_a_new_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES)
    escalated = _observe(
        3, "HIGH", 91.3, "BLOCK", 76.0, "KNOWN ATTACK", CHANGED_FEATURES,
        classification="MALICIOUS",
    )
    assert escalated["alert_created"] is True
    assert escalated["activity"]["alert_count"] == 2
    assert len(tracker.alerts()) == 2


def test_return_to_normal_keeps_alert_history():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES)
    assert len(tracker.alerts()) == 1

    back = _observe(3, "LOW", 21.0, "ALLOW", 5.2, "NORMAL", NORMAL_FEATURES)
    assert back["activity"]["status"] == "RETURNED_TO_NORMAL"
    assert back["alert_created"] is False
    # The alert history is preserved, and the incident is marked resolved.
    history = tracker.alerts()
    assert len(history) == 1
    assert history[0]["active"] is False
    assert history[0]["resolved_at"] is not None


def _active_alerts(activity_id: str = "ACT-TEST-1") -> List[Dict[str, Any]]:
    return [a for a in tracker.alerts() if a["activity_id"] == activity_id and a["active"]]


def test_escalation_supersedes_previous_alert_and_keeps_one_active():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    medium = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    high = _observe(
        3, "HIGH", 91.3, "BLOCK", 76.0, "KNOWN ATTACK", CHANGED_FEATURES,
        classification="MALICIOUS",
    )
    assert medium["alert_created"] is True
    assert high["alert_created"] is True

    history = tracker.alerts()
    assert len(history) == 2
    active = [a for a in history if a["active"]]
    assert len(active) == 1, "escalation must not leave two ACTIVE alerts"
    assert active[0]["escalation"] == "RISK_ESCALATION"

    superseded = next(a for a in history if a["escalation"] == "INITIAL_CHANGE")
    assert superseded["active"] is False
    assert superseded["resolved_at"] is not None
    assert superseded["resolved_reason"] == "SUPERSEDED"
    assert superseded["superseded_by"] == active[0]["alert_id"]


def test_alert_lifecycle_and_historical_backtracking_detail():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    changed = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    alert_id = changed["alert"]["alert_id"]

    acked = tracker.acknowledge_alert(alert_id, actor="analyst-a", note="investigating")
    assert acked["acknowledged"] is True
    assert acked["acknowledged_by"] == "analyst-a"
    assert acked["active"] is True

    detail = tracker.activity_detail("ACT-TEST-1")
    assert detail["activity"]["activity_id"] == "ACT-TEST-1"
    assert detail["backtracking"]["observation_count"] == 2
    assert len(detail["observations"]) == 2
    assert [row["decision"] for row in detail["backtracking"]["timeline"]] == [
        "ALLOW",
        "ALERT/VERIFY/RESTRICT",
    ]
    assert detail["backtracking"]["peak_risk_score"] == pytest.approx(56.9)
    assert detail["backtracking"]["reassessed_risk"]["score"] >= 56.9
    assert detail["backtracking"]["baseline_feature_changes"]
    assert len(detail["alerts"]) == 1

    resolved = tracker.resolve_alert(alert_id, reason="ANALYST_CONFIRMED_BENIGN", actor="analyst-a")
    assert resolved["active"] is False
    assert resolved["resolved_reason"] == "ANALYST_CONFIRMED_BENIGN"
    assert tracker.alert(alert_id)["lifecycle"][-1]["event"] == "RESOLVED"
    assert tracker.activity_detail("ACT-TEST-1")["activity"]["phase"] == "MONITORED"

    reopened = tracker.reopen_alert(alert_id, reason="NEW_EVIDENCE", actor="analyst-b")
    assert reopened["active"] is True
    assert reopened["resolved_at"] is None
    assert reopened["lifecycle"][-1]["event"] == "REOPENED"
    assert tracker.activity_detail("ACT-TEST-1")["activity"]["phase"] == "ESCALATED"


def test_alert_lifecycle_api_and_activity_detail_route():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    changed = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    alert_id = changed["alert"]["alert_id"]

    ack = client.post(f"/api/v1/monitoring/alerts/{alert_id}/acknowledge", json={"actor": "ui"})
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] is True

    resolved = client.post(f"/api/v1/monitoring/alerts/{alert_id}/resolve", json={"reason": "CHECKED"})
    assert resolved.status_code == 200
    assert resolved.json()["active"] is False

    reopened = client.post(f"/api/v1/monitoring/alerts/{alert_id}/reopen", json={"reason": "REOPEN"})
    assert reopened.status_code == 200
    assert reopened.json()["active"] is True

    detail = client.get("/api/v1/monitoring/activities/ACT-TEST-1")
    assert detail.status_code == 200
    body = detail.json()
    assert body["activity"]["activity_id"] == "ACT-TEST-1"
    assert body["backtracking"]["observation_count"] == 2
    assert body["backtracking"]["timeline"][0]["decision"] == "ALLOW"

    missing = client.post("/api/v1/monitoring/alerts/does-not-exist/acknowledge", json={})
    assert missing.status_code == 400


def test_repeated_polling_does_not_duplicate_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    first = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    assert first["alert_created"] is True
    # Repeated polling of the SAME continuing state must not create new alerts.
    for i in range(3, 12):
        repeated = _observe(
            i, "MEDIUM", 57.0, "ALERT/VERIFY/RESTRICT", 35.0, "SUSPICIOUS", CHANGED_FEATURES
        )
        assert repeated["alert_created"] is False
    assert len(tracker.alerts()) == 1
    assert len(_active_alerts()) == 1


def test_resolution_closes_every_active_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES)
    _observe(
        3, "HIGH", 91.3, "BLOCK", 76.0, "KNOWN ATTACK", CHANGED_FEATURES,
        classification="MALICIOUS",
    )
    assert _active_alerts(), "incident must be active before returning to normal"

    back = _observe(4, "LOW", 21.0, "ALLOW", 5.2, "NORMAL", NORMAL_FEATURES)
    assert back["activity"]["status"] == "RETURNED_TO_NORMAL"
    assert _active_alerts() == [], "returning to normal must close ALL active alerts"
    assert all(a["resolved_at"] is not None for a in tracker.alerts())


def test_new_incident_after_resolution_creates_a_new_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    first = _observe(
        2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    _observe(3, "LOW", 21.0, "ALLOW", 5.2, "NORMAL", NORMAL_FEATURES)  # resolve
    second = _observe(
        4, "MEDIUM", 58.0, "ALERT/VERIFY/RESTRICT", 36.0, "SUSPICIOUS", CHANGED_FEATURES
    )
    assert second["alert_created"] is True
    assert second["alert"]["alert_id"] != first["alert"]["alert_id"]

    active = _active_alerts()
    assert len(active) == 1
    assert active[0]["alert_id"] == second["alert"]["alert_id"]
    # A new incident still preserves the original ALLOW analysis.
    assert active[0]["original_analysis"]["decision"] == "ALLOW"
    assert active[0]["original_analysis"]["risk_category"] == "LOW"


def test_polling_after_resolution_never_recreates_the_alert():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(2, "MEDIUM", 56.9, "ALERT/VERIFY/RESTRICT", 34.0, "SUSPICIOUS", CHANGED_FEATURES)
    _observe(3, "LOW", 21.0, "ALLOW", 5.2, "NORMAL", NORMAL_FEATURES)
    settled = len(tracker.alerts())

    for i in range(10, 20):
        polled = _observe(i, "LOW", 21.0, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
        assert polled["alert_created"] is False
    assert len(tracker.alerts()) == settled
    assert _active_alerts() == []


def test_anomaly_is_not_treated_as_a_verified_attack():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    result = _observe(
        2, "HIGH", 90.7, "BLOCK", 88.0, "ANOMALOUS", CHANGED_FEATURES,
        anomaly_score=0.95, malicious_probability=0.1, classification="BENIGN",
    )
    alert = result["alert"]
    assert alert["detection_status"] == "ANOMALOUS"
    assert alert["threat_verdict"] == "ANOMALOUS_UNVERIFIED"
    assert alert["threat_verdict"] != "KNOWN_ATTACK_PATTERN"
    assert "not a confirmed" in alert["explanation"]


def test_initially_suspicious_activity_is_not_a_post_allow_alert():
    # No prior ALLOW -> no post-allow alert incident.
    result = _observe(1, "HIGH", 91.3, "BLOCK", 76.0, "KNOWN ATTACK", CHANGED_FEATURES)
    assert result["activity"]["post_allow_eligible"] is False
    assert result["alert_created"] is False
    assert tracker.alerts() == []


def test_uncorrelated_window_is_not_tracked():
    assert tracker.observe({"window_id": "lonely"}, _analysis(
        "LOW", 10.0, "ALLOW", 1.0, "NORMAL", NORMAL_FEATURES
    )) is None
    assert tracker.activities() == []


# ---------------------------------------------------------------------------
# Core Idea 2 - API level with the automatic controlled demonstration
# ---------------------------------------------------------------------------

STUB_STATUSES = {
    "NORMAL": "NORMAL",
    "SUSPICIOUS": "SUSPICIOUS",
    "HIGH_RISK": "KNOWN ATTACK",
    "ANOMALOUS": "ANOMALOUS",
}
STUB_TABLE = {
    "NORMAL": ("LOW", 21.2, 0.006, "BENIGN", "ALLOW", 5.0),
    "SUSPICIOUS": ("MEDIUM", 56.9, 0.259, "MALICIOUS", "ALERT/VERIFY/RESTRICT", 45.0),
    "HIGH_RISK": ("HIGH", 91.3, 1.0, "MALICIOUS", "BLOCK", 88.0),
    "ANOMALOUS": ("HIGH", 90.7, 1.0, "BENIGN", "BLOCK", 90.0),
}


def _scenario_stub(_payload: Dict[str, Any]) -> Dict[str, Any]:
    source = getattr(ms.MON, "source", None)
    scenario = str(getattr(source, "scenario", "NORMAL") or "NORMAL")
    risk, score, anomaly, label, decision, deviation = STUB_TABLE.get(
        scenario, STUB_TABLE["NORMAL"]
    )
    return _analysis(
        risk, score, decision, deviation, STUB_STATUSES[scenario],
        NORMAL_FEATURES if scenario == "NORMAL" else CHANGED_FEATURES,
        anomaly_score=anomaly, malicious_probability=0.9 if label == "MALICIOUS" else 0.05,
        classification=label,
    )


@pytest.fixture
def automatic_demo(monkeypatch):
    monkeypatch.setattr(ms, "AUTO_WINDOW_INTERVAL", 0.05)
    monkeypatch.setattr(ms, "analyze_window", _scenario_stub)
    client.post("/api/v1/monitoring/stop")
    yield
    client.post("/api/v1/monitoring/stop")


def _wait_for(predicate, deadline: float = 10.0, step: float = 0.05) -> bool:
    end = time.time() + deadline
    while time.time() < end:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def test_automatic_demo_produces_allow_then_alert(automatic_demo):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(tracker.alerts()) >= 1), "demo must raise an alert"
    finally:
        client.post("/api/v1/monitoring/stop")

    activities = client.get("/api/v1/monitoring/activities").json()["activities"]
    demo = next(a for a in activities if a["activity_id"] == DEMO)
    assert demo["post_allow_eligible"] is True
    assert demo["observations"] >= 2
    assert demo["original_analysis"]["decision"] == "ALLOW"
    assert demo["original_analysis"]["detection_status"] == "NORMAL"

    alerts = client.get("/api/v1/monitoring/alerts").json()["alerts"]
    assert alerts, "alerts endpoint must expose the behaviour-change alert"
    # The FIRST alert after the ALLOW is the incident's INITIAL_CHANGE; a faster
    # machine may already have escalated it, so select it deterministically.
    alert = next(a for a in alerts if a["escalation"] == "INITIAL_CHANGE")
    assert alert["activity_id"] == DEMO
    assert alert["previous"]["decision"] == "ALLOW"
    assert alert["current"]["decision"] != "ALLOW"
    assert alert["original_analysis"]["decision"] == "ALLOW"
    assert alert["explanation"]


def test_automatic_demo_never_shows_multiple_active_alerts(automatic_demo):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(tracker.alerts()) >= 1)
        # Sample repeatedly across the internal scenario cycle: an activity must
        # never have more than one ACTIVE alert at a time.
        for _ in range(40):
            assert len(_active_alerts(DEMO)) <= 1
            time.sleep(0.05)
    finally:
        client.post("/api/v1/monitoring/stop")
    assert len(_active_alerts(DEMO)) <= 1


def test_alerts_endpoint_polling_is_idempotent(automatic_demo):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(tracker.alerts()) >= 1)
    finally:
        client.post("/api/v1/monitoring/stop")

    first = client.get("/api/v1/monitoring/alerts").json()["alerts"]
    assert first
    for _ in range(5):
        again = client.get("/api/v1/monitoring/alerts").json()["alerts"]
        assert len(again) == len(first), "GET /alerts must not create alerts"
        assert [a["alert_id"] for a in again] == [a["alert_id"] for a in first]


def test_alert_detail_endpoint_and_missing_alert(automatic_demo):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(tracker.alerts()) >= 1)
    finally:
        client.post("/api/v1/monitoring/stop")
    alert_id = tracker.alerts()[0]["alert_id"]

    detail = client.get(f"/api/v1/monitoring/alerts/{alert_id}")
    assert detail.status_code == 200, detail.text
    assert detail.json()["alert_id"] == alert_id
    assert detail.json()["original_analysis"] is not None
    assert detail.json()["updated_analysis"] is not None

    missing = client.get("/api/v1/monitoring/alerts/no-such-alert")
    assert missing.status_code == 400


def test_stop_preserves_results_and_alerts(automatic_demo):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(tracker.alerts()) >= 1)
    finally:
        client.post("/api/v1/monitoring/stop")

    results_after_stop = len(ms.MON.results)
    alerts_after_stop = len(tracker.alerts())
    assert results_after_stop >= 1
    assert alerts_after_stop >= 1

    # No further processing happens once STOPPED, and nothing is deleted.
    assert not _wait_for(lambda: len(ms.MON.results) > results_after_stop, deadline=0.6)
    assert len(tracker.alerts()) == alerts_after_stop
    assert len(ms.MON.results) == results_after_stop

    # API state is still fully readable after STOP.
    assert client.get("/api/v1/monitoring/status").json()["state"] == "STOPPED"
    assert client.get("/api/v1/monitoring/alerts").json()["alerts"]


def test_blocked_records_remain_visible(automatic_demo):
    baseline = len(ms.MON.results)
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: len(ms.MON.results) >= baseline + 4)
    finally:
        client.post("/api/v1/monitoring/stop")
    blocked = [
        r for r in ms.MON.results if str(r.get("risk_category")).upper() == "HIGH"
    ]
    assert blocked, "the demo produces HIGH windows"
    active_ids = {w["window_id"] for w in client.get("/api/v1/monitoring/active").json()["events"]}
    assert blocked[0]["window_id"] in active_ids


# ---------------------------------------------------------------------------
# Core Idea 1 + 2 with the real trained pipeline
# ---------------------------------------------------------------------------


@requires_ml
def test_real_pipeline_known_attack_detected():
    client.post("/api/v1/monitoring/stop")
    client.post("/api/v1/monitoring/start")
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "HIGH_RISK"})
        assert r.status_code == 200, r.text
        wid = r.json()["window_id"]
        report = client.get(f"/api/v1/monitoring/review/{wid}").json()
        assert report["detection_status"] == "KNOWN ATTACK"
        assert report["classification"] == "MALICIOUS"
        assert report["risk_level"] == "HIGH"
    finally:
        client.post("/api/v1/monitoring/stop")


@requires_ml
def test_real_pipeline_unknown_pattern_is_anomalous_not_attack():
    client.post("/api/v1/monitoring/stop")
    client.post("/api/v1/monitoring/start")
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "ANOMALOUS"})
        assert r.status_code == 200, r.text
        wid = r.json()["window_id"]
        report = client.get(f"/api/v1/monitoring/review/{wid}").json()
        assert report["detection_status"] == "ANOMALOUS"
        # An anomaly is never presented as a known/confirmed attack.
        assert report["detection_status"] != "KNOWN ATTACK"
    finally:
        client.post("/api/v1/monitoring/stop")


@requires_ml
def test_real_pipeline_normal_then_change_raises_post_allow_alert(monkeypatch):
    monkeypatch.setattr(ms, "AUTO_WINDOW_INTERVAL", 0.05)
    client.post("/api/v1/monitoring/stop")
    ms.tracking_reset()
    client.post("/api/v1/monitoring/start")
    try:
        # First the automatic demonstration observes NORMAL (ALLOW)...
        assert _wait_for(
            lambda: any(
                a["activity_id"] == DEMO and a["observations"] >= 1
                for a in tracker.activities()
            )
        )
        # ...then a later observation of the SAME activity changes behaviour.
        assert _wait_for(lambda: len(tracker.alerts()) >= 1, deadline=25.0), (
            "real pipeline must alert after the initial ALLOW"
        )
    finally:
        client.post("/api/v1/monitoring/stop")

    demo = next(a for a in tracker.activities() if a["activity_id"] == DEMO)
    assert demo["original_analysis"]["decision"] == "ALLOW"
    assert demo["original_analysis"]["detection_status"] == "NORMAL"
    assert demo["status"] in ("ESCALATED", "RETURNED_TO_NORMAL")
    # Select the incident's first (INITIAL_CHANGE) alert regardless of how far
    # the automatic cycle has since escalated.
    alert = next(
        a for a in tracker.alerts() if a["escalation"] == "INITIAL_CHANGE"
    )
    assert alert["previous"]["decision"] == "ALLOW"
    assert alert["current"]["risk_score"] >= alert["previous"]["risk_score"]
