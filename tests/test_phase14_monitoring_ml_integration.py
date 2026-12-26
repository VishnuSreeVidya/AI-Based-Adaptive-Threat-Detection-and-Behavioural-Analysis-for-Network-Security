"""Phase 14 monitoring-to-ML integration tests.

Covers the controlled telemetry source, the 41-feature adapter, the window
analysis service, the orchestrator's analyzer wiring, the
``POST /api/v1/monitoring/process`` endpoint and the end-to-end property that
the four controlled scenarios produce distinct risk outcomes from the shared
Phase 3/4/5/7/8 pipeline (no hard-coded decisions, no retraining, no captured
traffic).

Skipped automatically when trained artifacts / processed splits are absent
(regenerate them with the Phase 2-4 pipelines; they are intentionally not
committed to git).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from monitoring.aggregator import aggregate_events
from monitoring.controlled_source import SCENARIOS, ControlledTelemetrySource
from monitoring.feature_adapter import (
    NOT_OBSERVABLE_FEATURES,
    adapt_window,
)

client = TestClient(app, raise_server_exceptions=False)

RF_PATH = Path("data/models/known_threat_binary_rf.pkl")
AE_PATH = Path("data/models/gcae_unknown_anomaly.pt")
META_PATH = Path("data/processed/preprocessing_metadata.json")
SCALER_PATH = Path("data/processed/scaler.pkl")
X_TRAIN_PATH = Path("data/processed/X_train.parquet")
Y_TRAIN_PATH = Path("data/processed/y_train.parquet")
BASELINE_PATH = Path("data/models/behaviour_baseline.json")

TRAINED_MODELS = RF_PATH.exists() and AE_PATH.exists()
CONTRACT_PRESENT = META_PATH.exists() and SCALER_PATH.exists()
TRAIN_SPLIT_PRESENT = X_TRAIN_PATH.exists() and Y_TRAIN_PATH.exists()

requires_models = pytest.mark.skipif(
    not TRAINED_MODELS,
    reason="trained Phase 3/4 artifacts missing - regenerate via the training pipeline",
)
requires_contract = pytest.mark.skipif(
    not (TRAINED_MODELS and CONTRACT_PRESENT),
    reason="preprocessing contract/scaler missing - regenerate via the preprocessing pipeline",
)
requires_full = pytest.mark.skipif(
    not (TRAINED_MODELS and CONTRACT_PRESENT and TRAIN_SPLIT_PRESENT),
    reason="trained artifacts + processed train split missing - regenerate via Phase 2-4",
)


def normal_payload() -> dict:
    src = ControlledTelemetrySource("NORMAL")
    events = src.events
    return {
        "window_id": "phase14-normal",
        "timestamp": 1_700_000_000.0,
        "features": aggregate_events(events),
        "events": [e.to_dict() for e in events],
    }


# --------------------------------------------------------------------------
# Controlled telemetry source (safe/controlled/local only)
# --------------------------------------------------------------------------


def test_controlled_source_exposes_four_deterministic_scenarios():
    assert SCENARIOS == ("NORMAL", "SUSPICIOUS", "HIGH_RISK", "ANOMALOUS")
    for name in SCENARIOS:
        first = ControlledTelemetrySource(name).events
        second = ControlledTelemetrySource(name).events
        assert 1 <= len(first) <= 5, f"{name} must respect the <=5 event window cap"
        assert [e.to_dict() for e in first] == [e.to_dict() for e in second]
        assert ControlledTelemetrySource(name).scenario == name


def test_controlled_events_are_labelled_controlled_demo():
    for name in SCENARIOS:
        for event in ControlledTelemetrySource(name).events:
            assert event.source == "controlled-demo"
            assert event.metadata.get("scenario_controlled") is True
            assert 0.0 < event.timestamp < 2_000_000_000.0
            assert event.protocol in {"HTTPS", "HTTP", "TCP", "SSH", "DNS"}


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError):
        ControlledTelemetrySource("MADE_UP")


# --------------------------------------------------------------------------
# Orchestrator analyzer wiring (no trained artifacts required)
# --------------------------------------------------------------------------


def test_orchestrator_reports_analyzer_failure_without_raising():
    from monitoring.orchestrator import MonitoringOrchestrator

    def broken(_payload):
        raise RuntimeError("artifact unavailable")

    mon = MonitoringOrchestrator(analyzer=broken)
    mon.start()
    try:
        result = mon.process_window("w-failure")
    finally:
        mon.stop()
    assert result["decision"] == "MONITORING_ERROR"
    assert "artifact unavailable" in result["reasons"][0]
    assert "artifact unavailable" in result["analysis_error"]
    assert result["risk_category"] == "UNKNOWN"
    assert result["malicious_probability"] == 0.0


def test_orchestrator_merges_analysis_and_source_scenario():
    from monitoring.controlled_source import ControlledTelemetrySource
    from monitoring.orchestrator import MonitoringOrchestrator

    def fake_analyzer(payload):
        return {
            "malicious_probability": 0.42,
            "anomaly_score": 0.24,
            "initial_risk_score": 50.0,
            "behaviour_deviation_score": 22.9,
            "behaviour_top_contributors": [{"field": "data_volume", "contribution": 2.1}],
            "refined_risk_score": 56.9,
            "risk_category": "MEDIUM",
            "decision": "ALERT/VERIFY/RESTRICT",
        }

    mon = MonitoringOrchestrator(analyzer=fake_analyzer)
    mon.source = ControlledTelemetrySource("SUSPICIOUS")
    mon.start()
    try:
        result = mon.process_window("w-merged")
    finally:
        mon.stop()

    assert result["malicious_probability"] == 0.42
    assert result["decision"] == "ALERT/VERIFY/RESTRICT"
    assert result["source_scenario"] == "SUSPICIOUS"
    assert result["top_contributors"] == result["behaviour_top_contributors"]
    assert result["window_id"] == "w-merged"


# --------------------------------------------------------------------------
# Process endpoint contract (lifecycle + validation, no models required)
# --------------------------------------------------------------------------


def test_process_endpoint_requires_active_monitor():
    client.post("/api/v1/monitoring/stop")
    r = client.post("/api/v1/monitoring/process", json={"scenario": "NORMAL"})
    assert r.status_code == 400
    assert "monitor not active" in r.json()["detail"]


def test_process_endpoint_rejects_unknown_scenario():
    client.post("/api/v1/monitoring/stop")
    r = client.post("/api/v1/monitoring/process", json={"scenario": "MADE_UP"})
    assert r.status_code == 422


def test_process_endpoint_defaults_to_normal_scenario():
    client.post("/api/v1/monitoring/stop")
    # An empty body passes schema validation (scenario defaults) and then
    # fails only on the lifecycle rule, proving the default is accepted.
    r = client.post("/api/v1/monitoring/process", json={})
    assert r.status_code == 400
    assert r.json()["detail"] == "monitor not active"


# --------------------------------------------------------------------------
# 41-feature adapter
# --------------------------------------------------------------------------


@requires_contract
def test_adapter_covers_full_contract_with_finite_values():
    payload = normal_payload()
    adapted = adapt_window(payload["features"], payload["events"])

    contract = json.loads(META_PATH.read_text(encoding="utf-8"))
    assert adapted.feature_names == contract["feature_names"]
    assert set(adapted.model) == set(adapted.raw) == set(adapted.feature_names)
    assert len(adapted.model) == 41
    assert all(isinstance(v, float) and v == v for v in adapted.model.values())

    availability = adapted.availability
    assert availability["total"] == 41
    assert availability["derived_count"] + availability["controlled_default_count"] == 41
    assert availability["default_policy"] == "benign_class_train_median"


@requires_contract
def test_adapter_reports_not_observable_features_as_controlled_defaults():
    payload = normal_payload()
    adapted = adapt_window(payload["features"], payload["events"])
    availability = adapted.availability

    assert len(NOT_OBSERVABLE_FEATURES) == 16
    assert availability["not_directly_observable"] == sorted(NOT_OBSERVABLE_FEATURES)
    assert set(NOT_OBSERVABLE_FEATURES) <= set(availability["controlled_default_features"])
    # Directly derived features are never silently defaulted.
    for derived in ("flow_duration", "Duration", "Rate", "IAT", "Tot sum", "AVG"):
        assert derived in availability["derived_features"]


@requires_contract
def test_adapter_derives_iat_median_gap_and_duration_span():
    import joblib

    payload = normal_payload()
    adapted = adapt_window(payload["features"], payload["events"])
    contract = json.loads(META_PATH.read_text(encoding="utf-8"))
    scaler = joblib.load(SCALER_PATH)
    names = contract["feature_names"]

    iat_index = names.index("IAT")
    assert adapted.raw["IAT"] == pytest.approx(0.1665 * 1e9, rel=1e-6)
    expected_iat = (adapted.raw["IAT"] - scaler.mean_[iat_index]) / scaler.scale_[iat_index]
    assert adapted.model["IAT"] == pytest.approx(expected_iat, rel=1e-9)

    span_index = names.index("Duration")
    assert adapted.raw["Duration"] == pytest.approx(99.0, rel=1e-6)
    expected_duration = (
        adapted.raw["Duration"] - scaler.mean_[span_index]
    ) / scaler.scale_[span_index]
    assert adapted.model["Duration"] == pytest.approx(expected_duration, rel=1e-9)


@requires_contract
def test_adapter_defaults_match_benign_training_medians():
    import pandas as pd

    payload = normal_payload()
    adapted = adapt_window(payload["features"], payload["events"])

    X = pd.read_parquet(X_TRAIN_PATH)
    y = pd.read_parquet(Y_TRAIN_PATH)
    label_col = y.columns[0]
    benign = X.loc[y.index[y[label_col] == "BenignTraffic"]]
    benign_medians = benign.median(numeric_only=True)

    # X_train is stored pre-scaled, so its benign median is the z-space value
    # the adapter must reproduce for features that are not observable.
    for feature in ("rst_count", "urg_count", "Number", "Weight", "Variance"):
        assert adapted.model[feature] == pytest.approx(
            float(benign_medians[feature]), rel=1e-6
        ), feature


# --------------------------------------------------------------------------
# Window analysis service (shared ML pipeline, no mocks)
# --------------------------------------------------------------------------


@requires_full
def test_analyze_window_returns_shared_pipeline_fields():
    from backend.app.services.window_analysis_service import analyze_window

    result = analyze_window(normal_payload())

    for key in (
        "malicious_probability",
        "classification",
        "anomaly_score",
        "initial_risk_score",
        "behaviour_deviation_score",
        "behavioural_adjustment",
        "refined_risk_score",
        "risk_category",
        "decision",
        "reasons",
        "decision_trace",
        "feature_availability",
    ):
        assert key in result, key

    assert 0.0 <= result["malicious_probability"] <= 1.0
    assert 0.0 <= result["anomaly_score"] <= 1.0
    assert 0.0 <= result["refined_risk_score"] <= 100.0
    assert result["classification"] in ("BENIGN", "MALICIOUS")
    assert result["decision"] in ("ALLOW", "ALERT/VERIFY/RESTRICT", "BLOCK")
    assert result["reasons"]
    assert result["decision_trace"]
    assert result["feature_availability"]["total"] == 41


@requires_full
def test_analyze_window_publishes_compact_anomaly_explanation():
    from backend.app.services.window_analysis_service import analyze_window

    result = analyze_window(normal_payload())
    exp = result["anomaly_explanation"]
    assert exp["feature_space"] == "model_scaled"
    assert "not proof of attack" in exp["disclaimer"].lower()
    contributors = exp["top_contributors"]
    assert 0 < len(contributors) <= 5
    for c in contributors:
        for key in ("feature", "input_value", "reconstructed_value", "squared_error", "contribution"):
            assert key in c, key
    for a, b in zip(contributors, contributors[1:]):
        assert a["squared_error"] >= b["squared_error"]


@requires_full
def test_analyze_window_scores_controlled_behaviour_without_touching_baseline():
    import hashlib

    from backend.app.services.window_analysis_service import (
        BEHAVIOUR_SCENARIO_ID,
        analyze_window,
    )

    assert BEHAVIOUR_SCENARIO_ID == "MONITORING_CONTROLLED_WINDOW"
    before = hashlib.sha256(BASELINE_PATH.read_bytes()).hexdigest()

    result = analyze_window(normal_payload())

    after = hashlib.sha256(BASELINE_PATH.read_bytes()).hexdigest()
    assert before == after, "monitoring must never rewrite the Phase 7 baseline"
    assert 0.0 <= result["behaviour_deviation_score"] <= 100.0
    assert result["behaviour_category"] in ("LOW", "MEDIUM", "HIGH")
    assert isinstance(result["behaviour_top_contributors"], list)


# --------------------------------------------------------------------------
# End-to-end: four scenarios, distinct risk outcomes (unmocked pipeline)
# --------------------------------------------------------------------------


@requires_full
def test_four_scenarios_produce_distinct_risk_outcomes():
    client.post("/api/v1/monitoring/stop")
    assert client.post("/api/v1/monitoring/start").status_code == 200
    results = {}
    try:
        for scenario in SCENARIOS:
            r = client.post("/api/v1/monitoring/process", json={"scenario": scenario})
            assert r.status_code == 200, (scenario, r.text)
            body = r.json()
            assert body["source_scenario"] == scenario
            results[scenario] = body
    finally:
        client.post("/api/v1/monitoring/stop")

    normal = results["NORMAL"]
    suspicious = results["SUSPICIOUS"]
    high_risk = results["HIGH_RISK"]
    anomalous = results["ANOMALOUS"]

    # NORMAL: benign-class window, allowed by the adaptive risk decision.
    assert normal["classification"] == "BENIGN"
    assert normal["malicious_probability"] < 0.05
    assert normal["risk_category"] == "LOW"
    assert normal["decision"] == "ALLOW"

    # SUSPICIOUS: middle band -> medium risk -> guarded decision.
    assert 0.3 < suspicious["malicious_probability"] < 0.7
    assert suspicious["risk_category"] == "MEDIUM"
    assert suspicious["decision"] == "ALERT/VERIFY/RESTRICT"

    # HIGH_RISK / ANOMALOUS: clearly above the blocking threshold.
    for scenario in ("HIGH_RISK", "ANOMALOUS"):
        body = results[scenario]
        assert body["risk_category"] == "HIGH"
        assert body["decision"] == "BLOCK"
        assert body["refined_risk_score"] > 70.0

    # Ordering + distinctness (no hard-coded identical outputs).
    assert normal["malicious_probability"] < suspicious["malicious_probability"]
    worst = min(high_risk["malicious_probability"], anomalous["malicious_probability"])
    assert suspicious["malicious_probability"] < worst
    assert len({r["decision"] for r in results.values()}) == 3
    assert {r["risk_category"] for r in results.values()} == {"LOW", "MEDIUM", "HIGH"}
    assert all(r["refined_risk_score"] != results["NORMAL"]["refined_risk_score"] for r in (suspicious,))


@requires_full
def test_process_results_surface_in_monitoring_events():
    client.post("/api/v1/monitoring/stop")
    assert client.post("/api/v1/monitoring/start").status_code == 200
    try:
        r = client.post("/api/v1/monitoring/process", json={"scenario": "HIGH_RISK"})
        assert r.status_code == 200
    finally:
        client.post("/api/v1/monitoring/stop")

    events = client.get("/api/v1/monitoring/events").json()["events"]
    assert events, "processed window must be retained in the events feed"
    latest = events[-1]
    assert latest["source_scenario"] == "HIGH_RISK"
    assert latest["decision"] == "BLOCK"
    assert 0.0 <= latest["malicious_probability"] <= 1.0
    assert 0.0 <= latest["anomaly_score"] <= 1.0
    assert latest["feature_availability"]["total"] == 41
