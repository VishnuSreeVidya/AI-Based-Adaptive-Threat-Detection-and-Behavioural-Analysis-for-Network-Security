"""Automatic (no-scenario-selection) monitoring tests (Phase 16).

Covers the redesign where the user only STARTs/STOPs the monitor and the
controlled telemetry source feeds windows by itself:

  * START begins automatic window production (never clears stored results)
  * STOP halts production without touching stored results
  * PAUSE pauses production, RESUME continues it
  * automatic windows follow the internal deterministic scenario cycle
  * every window carries a pipeline-derived detection_status
    (NORMAL / SUSPICIOUS / KNOWN ATTACK / ANOMALOUS) independent of risk
  * review reports publish detection_status and decision_state
    (PENDING / USER_ALLOWED / USER_BLOCKED / VERIFIED)
  * malformed requests are rejected with 422
  * user decisions never modify models or behaviour baselines

Fast tests stub ``monitoring_service.analyze_window`` so automatic
production can be exercised deterministically; the end-to-end suite runs the
real ML pipeline and is skipped when trained artifacts are absent.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import monitoring_service as ms
from monitoring.controlled_source import SCENARIOS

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

STUB_STATUSES = {
    "NORMAL": "NORMAL",
    "SUSPICIOUS": "SUSPICIOUS",
    "HIGH_RISK": "KNOWN ATTACK",
    "ANOMALOUS": "ANOMALOUS",
}


def _scenario_stub(_payload: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic stand-in for the real analysis.

    analyze_window receives the raw telemetry payload only, so the controlled
    scenario is read from the source that produced it (MON.source is set, under
    the process lock, before the orchestrator analyses the window).
    """
    source = getattr(ms.MON, "source", None)
    scenario = str(getattr(source, "scenario", "NORMAL") or "NORMAL")
    table = {
        "NORMAL": ("LOW", 21.2, 0.006, "BENIGN", "ALLOW"),
        "SUSPICIOUS": ("MEDIUM", 56.9, 0.259, "MALICIOUS", "ALERT/VERIFY/RESTRICT"),
        "HIGH_RISK": ("HIGH", 91.3, 1.0, "MALICIOUS", "BLOCK"),
        "ANOMALOUS": ("HIGH", 90.7, 1.0, "MALICIOUS", "BLOCK"),
    }
    risk, score, anomaly, label, decision = table.get(scenario, table["NORMAL"])
    return {
        "malicious_probability": 0.567 if risk == "MEDIUM" else 0.05,
        "classification": label,
        "anomaly_score": anomaly,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": risk,
        "missing_feature_count": 0,
        "behaviour_deviation_score": {"LOW": 12.0, "MEDIUM": 45.0, "HIGH": 88.0}[risk],
        "behaviour_category": risk,
        "behaviour_top_contributors": [
            {"feature": "failed_connection_count", "contribution": 1.4}
        ],
        "behaviour_features": {"failed_connection_count": 6.0, "connection_count": 12.0},
        "behaviour_feature_deviations": {},
        "behavioural_adjustment": 0.0,
        "refined_risk_score": score,
        "risk_category": risk,
        "detection_status": STUB_STATUSES[scenario],
        "decision": decision,
        "reasons": ["behaviour deviation above the normal baseline"],
        "decision_trace": {
            "initial_risk_score": score - 5.0,
            "risk_category": risk,
            "refined_risk_score": score,
            "decision": decision,
        },
        "feature_availability": {"total": 41},
    }


@pytest.fixture
def fast_auto(monkeypatch):
    """Tiny window interval so automatic production is fast in tests."""
    monkeypatch.setattr(ms, "AUTO_WINDOW_INTERVAL", 0.05)


@pytest.fixture
def stubbed_pipeline(monkeypatch):
    monkeypatch.setattr(ms, "analyze_window", _scenario_stub)


@pytest.fixture
def monitor(fast_auto, stubbed_pipeline):
    client.post("/api/v1/monitoring/stop")
    yield
    client.post("/api/v1/monitoring/stop")


def _count() -> int:
    return len(ms.MON.results)


def _wait_for(
    predicate, deadline: float = 10.0, step: float = 0.05
) -> bool:
    end = time.time() + deadline
    while time.time() < end:
        if predicate():
            return True
        time.sleep(step)
    return predicate()


def _window_sources() -> List[str]:
    return [r.get("source_scenario") for r in ms.MON.results]


def _window_statuses() -> List[str]:
    return [r.get("detection_status") or "UNKNOWN" for r in ms.MON.results]


# --------------------------------------------------------------------------
# START begins automatic production and never clears stored results
# --------------------------------------------------------------------------


def test_start_does_not_clear_existing_results(monitor, stubbed_pipeline):
    client.post("/api/v1/monitoring/start")
    try:
        seeded = _count()
        r = client.post("/api/v1/monitoring/process", json={"scenario": "NORMAL"})
        assert r.status_code == 200, r.text
        seeded_window_id = r.json()["window_id"]
    finally:
        client.post("/api/v1/monitoring/stop")

    count_after_stop = _count()
    assert count_after_stop >= 1

    started = client.post("/api/v1/monitoring/start")
    assert started.status_code == 200, started.text
    try:
        # start() must never wipe results produced before it (automatic
        # production may legitimately add new windows, but never remove).
        assert _count() >= count_after_stop
        ids = {w.get("window_id") for w in ms.MON.results}
        assert seeded_window_id in ids, "pre-existing results must be preserved"
        grew = _wait_for(lambda: _count() > count_after_stop)
        assert grew, "automatic production should add windows after START"
    finally:
        client.post("/api/v1/monitoring/stop")


def test_start_with_manual_interval_preserves_results(monitor, stubbed_pipeline):
    started = client.post("/api/v1/monitoring/start")
    assert started.status_code == 200, started.text
    try:
        assert _wait_for(lambda: _count() >= 1)
    finally:
        client.post("/api/v1/monitoring/stop")
    assert client.get("/api/v1/monitoring/status").json()["state"] == "STOPPED"


def test_automatic_windows_follow_the_internal_cycle(monitor, stubbed_pipeline):
    baseline = _count()
    client.post("/api/v1/monitoring/start")
    try:
        produced = _wait_for(lambda: _count() >= baseline + 4)
        assert produced, "monitor must produce the full scenario cycle"
        assert _window_sources()[baseline : baseline + 4] == [
            "NORMAL",
            "SUSPICIOUS",
            "HIGH_RISK",
            "ANOMALOUS",
        ]
    finally:
        client.post("/api/v1/monitoring/stop")


def test_automatic_windows_carry_detection_status(monitor, stubbed_pipeline):
    baseline = _count()
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: _count() >= baseline + 4)
        assert _window_statuses()[baseline : baseline + 4] == [
            "NORMAL",
            "SUSPICIOUS",
            "KNOWN ATTACK",
            "ANOMALOUS",
        ]
    finally:
        client.post("/api/v1/monitoring/stop")


# --------------------------------------------------------------------------
# STOP halts production, PAUSE pauses it, RESUME continues it
# --------------------------------------------------------------------------


def test_stop_halts_automatic_production(monitor, stubbed_pipeline):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: _count() >= 1)
        stopped = client.post("/api/v1/monitoring/stop")
        assert stopped.status_code == 200, stopped.text
        after_stop = _count()
        assert after_stop >= 1
        # Give the racer plenty of time to misbehave if STOP did not hold.
        assert not _wait_for(lambda: _count() > after_stop, deadline=0.6)
        assert client.get("/api/v1/monitoring/status").json()["state"] == "STOPPED"
        assert ms._AUTO_THREAD is None or not ms._AUTO_THREAD.is_alive()
    finally:
        client.post("/api/v1/monitoring/stop")


def test_pause_halts_and_resume_continues(monitor, stubbed_pipeline):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: _count() >= 1)
        paused = client.post("/api/v1/monitoring/pause")
        assert paused.status_code == 200, paused.text
        at_pause = _count()
        assert not _wait_for(lambda: _count() > at_pause, deadline=0.6)
        assert client.get("/api/v1/monitoring/status").json()["state"] == "PAUSED"

        resumed = client.post("/api/v1/monitoring/resume")
        assert resumed.status_code == 200, resumed.text
        assert _wait_for(lambda: _count() > at_pause)
    finally:
        client.post("/api/v1/monitoring/stop")


def test_manual_process_still_works_while_automatic_runs(monitor, stubbed_pipeline):
    client.post("/api/v1/monitoring/start")
    try:
        assert _wait_for(lambda: _count() >= 1)
        r = client.post("/api/v1/monitoring/process", json={"scenario": "NORMAL"})
        assert r.status_code == 200, r.text
        assert r.json()["window_id"]
    finally:
        client.post("/api/v1/monitoring/stop")


def test_repeated_start_is_rejected(monitor, stubbed_pipeline):
    client.post("/api/v1/monitoring/start")
    try:
        again = client.post("/api/v1/monitoring/start")
        assert again.status_code == 400
    finally:
        client.post("/api/v1/monitoring/stop")


# --------------------------------------------------------------------------
# review reports publish detection_status and decision_state
# --------------------------------------------------------------------------


def test_review_publishes_detection_status_and_decision_state(monitor):
    client.post("/api/v1/monitoring/start")
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"})
        assert r.status_code == 200, r.text
        wid = r.json()["window_id"]

        report = client.get(f"/api/v1/monitoring/review/{wid}").json()
        assert report["risk_level"] == "MEDIUM"
        assert report["detection_status"] == "SUSPICIOUS"
        assert report["decision_state"] == "PENDING"

        allowed = client.post(
            "/api/v1/monitoring/action", json={"window_id": wid, "action": "ALLOW"}
        )
        assert allowed.status_code == 200, allowed.text
        assert allowed.json()["decision_state"] == "USER_ALLOWED"
        assert allowed.json()["detection_status"] == "SUSPICIOUS"

        report = client.get(f"/api/v1/monitoring/review/{wid}").json()
        assert report["decision_state"] == "USER_ALLOWED"
        assert report["detection_status"] == "SUSPICIOUS"
    finally:
        client.post("/api/v1/monitoring/stop")


def test_verify_sets_decision_state_verified(monitor):
    client.post("/api/v1/monitoring/start")
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"})
        wid = r.json()["window_id"]
        verified = client.post(
            "/api/v1/monitoring/action", json={"window_id": wid, "action": "VERIFY"}
        )
        assert verified.status_code == 200, verified.text
        assert verified.json()["decision_state"] == "VERIFIED"
        assert verified.json()["verification_count"] == 1
    finally:
        client.post("/api/v1/monitoring/stop")


def test_high_windows_are_known_threat_or_anomalous(monitor):
    client.post("/api/v1/monitoring/start")
    try:
        for scenario, expected in (("HIGH_RISK", "KNOWN ATTACK"), ("ANOMALOUS", "ANOMALOUS")):
            r = client.post("/api/v1/monitoring/process", json={"scenario": scenario})
            assert r.status_code == 200, (scenario, r.text)
            wid = r.json()["window_id"]
            report = client.get(f"/api/v1/monitoring/review/{wid}").json()
            assert report["risk_level"] == "HIGH", scenario
            assert report["detection_status"] == expected, scenario
    finally:
        client.post("/api/v1/monitoring/stop")


# --------------------------------------------------------------------------
# malformed requests are rejected
# --------------------------------------------------------------------------


def test_malformed_action_request_is_rejected_with_422(monitor):
    r = client.post(
        "/api/v1/monitoring/action", json={"window_id": 5, "action": "ALLOW"}
    )
    assert r.status_code == 422, r.text


def test_malformed_verify_request_is_rejected_with_422(monitor):
    r = client.post("/api/v1/monitoring/verify", json={"window_id": 5})
    assert r.status_code == 422, r.text


# --------------------------------------------------------------------------
# user decisions never modify models or baselines
# --------------------------------------------------------------------------


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@requires_ml
def test_user_actions_do_not_modify_models_or_baseline():
    artifacts = [RF_PATH, AE_PATH, META_PATH, SCALER_PATH]
    before = {p.name: _sha256(p) for p in artifacts}

    client.post("/api/v1/monitoring/start")
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"})
        assert r.status_code == 200, r.text
        wid = r.json()["window_id"]
        original = client.get(f"/api/v1/monitoring/review/{wid}").json()

        assert client.post(
            "/api/v1/monitoring/action", json={"window_id": wid, "action": "VERIFY"}
        ).status_code == 200
        assert client.post(
            "/api/v1/monitoring/action", json={"window_id": wid, "action": "ALLOW"}
        ).status_code == 200

        after = {p.name: _sha256(p) for p in artifacts}
        assert before == after, "model/scaler/metadata artifacts must not change"

        # A freshly-run identical window must reproduce the exact behaviour score:
        # the behaviour baseline and refinement logic were never touched.
        r2 = client.post("/api/v1/monitoring/process", json={"scenario": "SUSPICIOUS"})
        assert r2.status_code == 200, r2.text
        rerun = client.get(f"/api/v1/monitoring/review/{r2.json()['window_id']}").json()
        assert rerun["risk_level"] == "MEDIUM"
        assert rerun["behaviour_deviation"] == pytest.approx(
            original["behaviour_deviation"], rel=1e-9
        )
        assert rerun["risk_score"] == pytest.approx(original["risk_score"], rel=1e-9)
    finally:
        client.post("/api/v1/monitoring/stop")


# --------------------------------------------------------------------------
# end-to-end: the real pipeline reproduces the automatic design decisions
# --------------------------------------------------------------------------


@requires_ml
def test_real_pipeline_automatic_windows_report_the_derived_statuses(fast_auto):
    client.post("/api/v1/monitoring/stop")
    baseline = _count()
    started = client.post("/api/v1/monitoring/start")
    assert started.status_code == 200, started.text
    try:
        produced = _wait_for(lambda: _count() >= baseline + 4, deadline=20.0)
        assert produced, "real pipeline must auto-produce the full scenario cycle"

        produced_windows = ms.MON.results[baseline : baseline + 4]
        sources = [w["source_scenario"] for w in produced_windows]
        statuses = [w["detection_status"] or "UNKNOWN" for w in produced_windows]
        risks = [w["risk_category"] for w in produced_windows]

        assert sources == ["NORMAL", "SUSPICIOUS", "HIGH_RISK", "ANOMALOUS"]
        assert statuses == ["NORMAL", "SUSPICIOUS", "KNOWN ATTACK", "ANOMALOUS"]
        assert risks[0] == "LOW"
        assert risks[1] == "MEDIUM"
        assert risks[2] == "HIGH"
        assert risks[3] == "HIGH"
    finally:
        client.post("/api/v1/monitoring/stop")