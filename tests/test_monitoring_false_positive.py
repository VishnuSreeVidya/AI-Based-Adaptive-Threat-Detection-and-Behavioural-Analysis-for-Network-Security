"""Step 6 false-positive tests for the monitoring decision workflow.

These tests assert that benign behaviour is never treated as a threat:

  * repeated NORMAL / LOW observations for one activity raise no alert and
    create no duplicate alerts;
  * an ANOMALOUS detection is never relabelled ``KNOWN ATTACK`` (neither in the
    behaviour-change alert's ``threat_verdict`` nor in the review report);
  * LOW-risk windows only ever permit CLOSE, and a rejected action never writes
    an audit record;
  * a short run of controlled benign windows stays LOW / CLOSE with zero alerts.

Fast by construction: the ML pipeline is never executed. Window analysis is
stubbed exactly the way the existing workflow tests do (``monkeypatch.setattr``
on ``monitoring_service.analyze_window``), the activity tracker is exercised
directly, and no server, background monitor, database or network is used.

Written for Step 6 but NOT executed by this step.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List

import pytest

from monitoring.errors import MonitoringError
from monitoring.state import MonitorState
from backend.app.services import activity_tracking_service as ats
from backend.app.services import monitoring_service as ms

DECISIONS = {"LOW": "ALLOW", "MEDIUM": "ALERT/VERIFY/RESTRICT", "HIGH": "BLOCK"}


# ---------------------------------------------------------------------------
# Helpers (same conventions as tests/test_monitoring_actions.py)
# ---------------------------------------------------------------------------


def _analysis(
    risk_category: str,
    score: float,
    *,
    detection_status: str = "UNKNOWN",
    decision: str | None = None,
    classification: str = "BENIGN",
    behaviour_deviation_score: float = 30.0,
    behaviour_features: Dict[str, float] | None = None,
) -> Dict[str, Any]:
    features = dict(
        behaviour_features
        if behaviour_features is not None
        else {"connection_count": 12.0, "data_volume": 4096.0}
    )
    return {
        "malicious_probability": 0.42 if risk_category == "MEDIUM" else 0.05,
        "classification": classification,
        "anomaly_score": 0.24,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": risk_category,
        "missing_feature_count": 0,
        "behaviour_deviation_score": behaviour_deviation_score,
        "behaviour_category": risk_category,
        "behaviour_top_contributors": [],
        "behaviour_features": features,
        "behaviour_feature_deviations": {},
        "behavioural_adjustment": 6.9,
        "refined_risk_score": score,
        "risk_category": risk_category,
        "decision": decision or DECISIONS[risk_category],
        "reasons": [] if risk_category == "LOW" else ["behaviour deviation above the normal baseline"],
        "decision_trace": {"risk_category": risk_category, "refined_risk_score": score},
        "detection_status": detection_status,
        "feature_availability": {"total": 41},
    }


def _benign_analysis() -> Dict[str, Any]:
    """The benign baseline used throughout these tests (LOW risk, NORMAL)."""
    return _analysis("LOW", 21.2, detection_status="NORMAL")


def _seed(category: str, window_id: str, score: float, **kwargs: Any) -> Dict[str, Any]:
    analysis = _analysis(category, score, **kwargs)
    win: Dict[str, Any] = {
        "timestamp": time.time(),
        "window_id": window_id,
        "monitoring_state": "RUNNING",
        "source_scenario": "TEST",
        "features": {},
        "top_contributors": [],
    }
    win.update(analysis)
    ms.MON.results.append(win)
    ms.remember_payload(
        {"window_id": window_id, "timestamp": win["timestamp"], "features": {}, "events": []}
    )
    return win


def _read_records(path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.fixture
def clean_monitoring_state():
    """Snapshot/restore the shared monitoring + tracking state around a test."""
    saved_state = ms.MON.state
    saved_source = ms.MON.source
    saved_results = list(ms.MON.results)
    saved_payloads = dict(ms._WINDOW_PAYLOADS)
    ms.tracking_reset()
    try:
        yield ms
    finally:
        ms.MON.state = saved_state
        ms.MON.source = saved_source
        ms.MON.results[:] = saved_results
        ms._WINDOW_PAYLOADS.clear()
        ms._WINDOW_PAYLOADS.update(saved_payloads)
        ms.tracking_reset()


# ---------------------------------------------------------------------------
# 1. Repeated benign observations never produce an alert (no false positive)
# ---------------------------------------------------------------------------


def test_repeated_normal_observations_never_raise_an_alert(clean_monitoring_state):
    benign = _benign_analysis()
    for i in range(25):
        result = ats.observe(
            {
                "activity_id": "ACT-FP-NORMAL",
                "window_id": f"fp-normal-{i}",
                "timestamp": 1000.0 + i,
            },
            benign,
        )
        assert result is not None
        assert result["alert_created"] is False
        assert result["alert"] is None

    views = ats.activities()
    assert len(views) == 1
    assert views[0]["activity_id"] == "ACT-FP-NORMAL"
    assert views[0]["alert_count"] == 0
    assert views[0]["status"] == "ALLOWED"
    assert views[0]["ever_escalated"] is False
    # No alert was ever created, so nothing is active either.
    assert ats.alerts() == []
    assert [a for a in ats.alerts() if a["active"]] == []


# ---------------------------------------------------------------------------
# 2. An anomalous detection is never labelled KNOWN ATTACK
# ---------------------------------------------------------------------------


def test_anomalous_detection_is_never_labelled_known_attack(clean_monitoring_state):
    # Tracker level: an anomaly-only escalation is published as UNVERIFIED.
    ats.observe(
        {"activity_id": "ACT-FP-ANOM", "window_id": "fp-anom-1", "timestamp": 1.0},
        _benign_analysis(),
    )
    result = ats.observe(
        {"activity_id": "ACT-FP-ANOM", "window_id": "fp-anom-2", "timestamp": 2.0},
        _analysis(
            "HIGH",
            90.7,
            detection_status="ANOMALOUS",
            decision="BLOCK",
            behaviour_deviation_score=88.0,
            behaviour_features={"connection_count": 40.0},
        ),
    )
    assert result["alert_created"] is True
    alert = result["alert"]
    assert alert["detection_status"] == "ANOMALOUS"
    assert alert["detection_status"] != "KNOWN ATTACK"
    assert alert["threat_verdict"] == "ANOMALOUS_UNVERIFIED"
    assert "not a confirmed or verified attack" in alert["explanation"]

    # Report level: the window's detection_status is passed through unchanged and
    # is never upgraded to a confirmed attack.
    _seed("HIGH", "fp-anom-report", 90.7, detection_status="ANOMALOUS", decision="BLOCK")
    report = ms.review_report("fp-anom-report")
    assert report["detection_status"] == "ANOMALOUS"
    assert report["detection_status"] != "KNOWN ATTACK"
    assert report["risk_level"] == "HIGH"


# ---------------------------------------------------------------------------
# 3. LOW-risk action contract + rejected actions are never audited
# ---------------------------------------------------------------------------


def test_low_risk_actions_follow_contract_and_are_never_audited(
    clean_monitoring_state, isolate_decision_journal
):
    _seed("LOW", "fp-low", 21.2)

    # LOW permits no security action at all.
    assert ms.actions_for("LOW") == ["CLOSE"]
    report = ms.review_report("fp-low")
    assert report["risk_level"] == "LOW"
    assert report["allowed_actions"] == ["CLOSE"]
    assert report["detection_status"] != "KNOWN ATTACK"

    for action in ("ALLOW", "VERIFY", "BLOCK"):
        with pytest.raises(MonitoringError):
            ms.apply_action("fp-low", action)

    # A rejected action must never create a persistent audit record.
    assert _read_records(isolate_decision_journal) == []
    assert not isolate_decision_journal.exists()


# ---------------------------------------------------------------------------
# 4. Controlled benign acceptance: a short NORMAL run stays LOW with no alerts
# ---------------------------------------------------------------------------


def test_benign_windows_are_low_risk_and_never_blocked(clean_monitoring_state, monkeypatch):
    # Deterministic benign outcome without ever running the ML pipeline.
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _benign_analysis())
    ms.MON.state = MonitorState.RUNNING

    produced = [ms.process_window("NORMAL") for _ in range(10)]
    assert len(produced) == 10
    for win in produced:
        assert win["risk_category"] == "LOW"
        assert win["detection_status"] != "KNOWN ATTACK"
        assert ms.actions_for(win["risk_category"]) == ["CLOSE"]
        assert "BLOCK" not in ms.actions_for(win["risk_category"])

    # A run of normal activity raises no false-positive alerts.
    assert ats.alerts() == []
    assert all(view["alert_count"] == 0 for view in ats.activities())
