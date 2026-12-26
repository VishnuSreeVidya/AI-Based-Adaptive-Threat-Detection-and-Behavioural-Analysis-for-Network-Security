"""Priority 4 focused tests: historical behaviour reassessment.

No ML inference, training, datasets, sandbox scenarios or production writes.
All state is in-memory; runtime/lifecycle persistence is redirected by conftest.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import activity_tracking_service as tracker
from backend.app.services import monitoring_service as ms

client = TestClient(app, raise_server_exceptions=False)

NORMAL_FEATURES = {"connection_count": 5.0, "data_volume": 100.0}
CHANGED_FEATURES = {"connection_count": 42.0, "data_volume": 8192.0}


@pytest.fixture(autouse=True)
def clean_tracking():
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
) -> Dict[str, Any]:
    return {
        "classification": "BENIGN" if category == "LOW" else "MALICIOUS",
        "malicious_probability": 0.05 if category == "LOW" else 0.7,
        "anomaly_score": 0.01 if category == "LOW" else 0.6,
        "initial_risk_score": score - 5.0,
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
    activity_id: str = "ACT-HIST-1",
) -> Dict[str, Any]:
    payload = {
        "activity_id": activity_id,
        "window_id": f"w-hist-{index}",
        "timestamp": 1_700_000_000.0 + index,
    }
    return tracker.observe(
        payload,
        _analysis(category, score, decision, deviation, detection_status, features),
    )


def _make_alert(activity_id: str = "ACT-HIST-1") -> Dict[str, Any]:
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES, activity_id)
    changed = _observe(
        2,
        "MEDIUM",
        56.9,
        "ALERT/VERIFY/RESTRICT",
        34.0,
        "SUSPICIOUS",
        CHANGED_FEATURES,
        activity_id,
    )
    assert changed is not None and changed["alert"] is not None
    return changed["alert"]


def test_alert_detail_and_list_include_historical_reassessment():
    alert = _make_alert()
    alert_id = alert["alert_id"]

    detail = client.get(f"/api/v1/monitoring/alerts/{alert_id}")
    assert detail.status_code == 200, detail.text
    body = detail.json()
    hr = body["historical_reassessment"]

    assert hr["current_refined_risk_score"] == pytest.approx(56.9)
    assert hr["current_risk_category"] == "MEDIUM"
    assert hr["historical_peak_risk_score"] == pytest.approx(56.9)
    assert hr["historical_peak_risk_category"] == "MEDIUM"
    assert hr["observation_count"] == 2
    assert hr["sufficient_history"] is True
    assert hr["insufficient_history"] is False
    assert len(hr["risk_trend"]) == 2
    assert [row["window_id"] for row in hr["risk_trend"]] == ["w-hist-1", "w-hist-2"]
    assert [row["decision"] for row in hr["risk_trend"]] == [
        "ALLOW",
        "ALERT/VERIFY/RESTRICT",
    ]
    assert hr["feature_changes"], "relevant feature changes must come from stored history"
    assert hr["feature_changes"][0]["feature"] in CHANGED_FEATURES
    assert hr["method"] == "max(current_refined_risk, historical_peak_risk)"
    assert hr["context_only"] is True
    assert hr["replaces_current_risk"] is False
    assert hr["changes_decisions"] is False
    assert "contextual evidence only" in hr["disclaimer"].lower()

    # Additive field: existing alert fields remain unchanged.
    assert body["current"]["risk_score"] == pytest.approx(56.9)
    assert body["updated_analysis"]["refined_risk_score"] == pytest.approx(56.9)
    assert body["original_analysis"]["decision"] == "ALLOW"

    listed = client.get("/api/v1/monitoring/alerts").json()["alerts"]
    assert listed[0]["historical_reassessment"]["observation_count"] == 2


def test_activity_detail_historical_reassessment_uses_existing_history():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(
        2,
        "MEDIUM",
        56.9,
        "ALERT/VERIFY/RESTRICT",
        34.0,
        "SUSPICIOUS",
        CHANGED_FEATURES,
    )
    _observe(
        3,
        "HIGH",
        91.3,
        "BLOCK",
        76.0,
        "KNOWN ATTACK",
        CHANGED_FEATURES,
    )

    response = client.get("/api/v1/monitoring/activities/ACT-HIST-1")
    assert response.status_code == 200, response.text
    body = response.json()
    hr = body["historical_reassessment"]

    assert hr["current_refined_risk_score"] == pytest.approx(91.3)
    assert hr["historical_peak_risk_score"] == pytest.approx(91.3)
    assert hr["observation_count"] == 3
    assert len(hr["risk_trend"]) == 3
    assert [row["refined_risk_score"] for row in hr["risk_trend"]] == [
        pytest.approx(21.2),
        pytest.approx(56.9),
        pytest.approx(91.3),
    ]
    assert hr["feature_changes"]
    assert hr["context_only"] is True
    assert "contextual evidence only" in hr["disclaimer"].lower()

    # Existing activity and backtracking fields stay intact.
    assert body["activity"]["current_risk_score"] == pytest.approx(91.3)
    assert body["activity"]["observations"] == 3
    assert body["backtracking"]["observation_count"] == 3
    assert body["backtracking"]["peak_risk_score"] == pytest.approx(91.3)


def test_current_risk_and_decisions_remain_unchanged_after_historical_peak():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    _observe(
        2,
        "HIGH",
        91.3,
        "BLOCK",
        76.0,
        "KNOWN ATTACK",
        CHANGED_FEATURES,
    )
    # The activity later returns to normal; current model risk is LOW again.
    _observe(3, "LOW", 21.0, "ALLOW", 5.2, "NORMAL", NORMAL_FEATURES)

    detail = client.get("/api/v1/monitoring/activities/ACT-HIST-1").json()
    hr = detail["historical_reassessment"]

    assert hr["current_refined_risk_score"] == pytest.approx(21.0)
    assert hr["current_risk_category"] == "LOW"
    assert hr["current_decision"] == "ALLOW"
    assert hr["historical_peak_risk_score"] == pytest.approx(91.3)
    assert hr["historical_peak_risk_category"] == "HIGH"
    assert hr["reassessed_risk_score"] == pytest.approx(91.3)
    assert hr["replaces_current_risk"] is False
    # Current stored model outcome is not overwritten by historical values.
    assert detail["activity"]["current_risk_score"] == pytest.approx(21.0)
    assert detail["activity"]["current_risk_category"] == "LOW"
    assert detail["activity"]["current_decision"] == "ALLOW"
    assert detail["backtracking"]["current"]["risk_score"] == pytest.approx(21.0)
    assert detail["backtracking"]["peak_risk_score"] == pytest.approx(91.3)


def test_missing_or_insufficient_history_is_reported_without_inventing_scores():
    _observe(1, "LOW", 21.2, "ALLOW", 5.0, "NORMAL", NORMAL_FEATURES)
    one = tracker.activity_detail("ACT-HIST-1")["historical_reassessment"]
    assert one["observation_count"] == 1
    assert one["insufficient_history"] is True
    assert one["sufficient_history"] is False
    assert one["historical_peak_risk_score"] == pytest.approx(21.2)
    assert len(one["risk_trend"]) == 1
    assert one["feature_changes"] == []
    assert one["context_only"] is True

    # Simulate a restored record that has no observation history.
    tracker._ACTIVITIES["ACT-HIST-1"]["observations_history"] = []
    missing = tracker.activity_detail("ACT-HIST-1")["historical_reassessment"]
    assert missing["observation_count"] == 0
    assert missing["insufficient_history"] is True
    assert missing["historical_peak_risk_score"] is None
    assert missing["historical_peak_risk_category"] == "UNKNOWN"
    assert missing["risk_trend"] == []
    assert missing["feature_changes"] == []
    assert missing["current_refined_risk_score"] == pytest.approx(21.2)
    assert "contextual evidence only" in missing["disclaimer"].lower()


def test_alert_detail_remains_available_without_activity_record():
    alert = _make_alert()
    alert_id = alert["alert_id"]
    # Simulate eviction of the activity record while the alert is preserved.
    tracker._ACTIVITIES.pop("ACT-HIST-1", None)
    body = tracker.alert(alert_id)
    hr = body["historical_reassessment"]
    assert hr["observation_count"] == 2
    assert hr["current_refined_risk_score"] == pytest.approx(56.9)
    assert hr["historical_peak_risk_score"] == pytest.approx(56.9)
    assert hr["context_only"] is True
    assert body["current"]["risk_score"] == pytest.approx(56.9)


def test_alert_lifecycle_preserves_reassessment_and_controls():
    alert = _make_alert()
    alert_id = alert["alert_id"]

    ack = client.post(
        f"/api/v1/monitoring/alerts/{alert_id}/acknowledge",
        json={"actor": "analyst-a", "note": "checking"},
    )
    assert ack.status_code == 200, ack.text
    ack_body = ack.json()
    assert ack_body["acknowledged"] is True
    assert ack_body["active"] is True
    assert ack_body["historical_reassessment"]["observation_count"] == 2
    assert ack_body["current"]["risk_score"] == pytest.approx(56.9)

    resolved = client.post(
        f"/api/v1/monitoring/alerts/{alert_id}/resolve",
        json={"actor": "analyst-a", "reason": "CHECKED"},
    )
    assert resolved.status_code == 200, resolved.text
    resolved_body = resolved.json()
    assert resolved_body["active"] is False
    assert resolved_body["resolved_reason"] == "CHECKED"
    assert resolved_body["historical_reassessment"]["context_only"] is True

    reopened = client.post(
        f"/api/v1/monitoring/alerts/{alert_id}/reopen",
        json={"actor": "analyst-b", "reason": "NEW_EVIDENCE"},
    )
    assert reopened.status_code == 200, reopened.text
    reopened_body = reopened.json()
    assert reopened_body["active"] is True
    assert reopened_body["lifecycle"][-1]["event"] == "REOPENED"
    assert reopened_body["historical_reassessment"]["observation_count"] == 2
    assert reopened_body["current"]["risk_score"] == pytest.approx(56.9)
