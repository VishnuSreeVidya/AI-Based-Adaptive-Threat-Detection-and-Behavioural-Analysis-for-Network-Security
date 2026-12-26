"""Phase 13 end-to-end integration tests.

These tests verify that the Phase 11 API actually reaches the Phase 3, 4, 5,
7, 9 and 10 modules (no stubbed constants), and that lifecycle errors are
reported as client errors instead of unhandled server errors.

Skipped automatically when trained artifacts / processed splits are absent
(regenerate them with the Phase 2-4 pipelines; they are intentionally not
committed to git).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app, raise_server_exceptions=False)

RF_PATH = Path("data/models/known_threat_binary_rf.pkl")
AE_PATH = Path("data/models/gcae_unknown_anomaly.pt")
META_PATH = Path("data/processed/preprocessing_metadata.json")
SCALER_PATH = Path("data/processed/scaler.pkl")
X_TEST_PATH = Path("data/processed/X_test.parquet")
Y_TEST_PATH = Path("data/processed/y_test.parquet")

TRAINED_MODELS = RF_PATH.exists() and AE_PATH.exists()
PROCESSED_SPLIT = X_TEST_PATH.exists() and Y_TEST_PATH.exists()

requires_models = pytest.mark.skipif(
    not TRAINED_MODELS,
    reason="trained Phase 3/4 artifacts missing - regenerate via the training pipeline",
)
requires_split = pytest.mark.skipif(
    not (TRAINED_MODELS and PROCESSED_SPLIT),
    reason="processed Phase 2 split missing - regenerate via the preprocessing pipeline",
)


@requires_models
def test_detection_partial_vector_is_scored_by_real_models():
    r = client.post(
        "/api/v1/detection/analyze",
        json={"features": {"rst_count": 4, "Rate": 12.0}},
    )
    assert r.status_code == 200
    body = r.json()
    assert 0.0 <= body["malicious_probability"] <= 1.0
    assert 0.0 <= body["anomaly_score"] <= 1.0
    assert 0.0 <= body["initial_risk_score"] <= 100.0
    assert body["classification"] in ("BENIGN", "MALICIOUS")
    assert body["missing_feature_count"] > 0
    # The pre-Phase-13 stub always returned these exact constants.
    assert (body["malicious_probability"], body["anomaly_score"], body["initial_risk_score"]) != (
        0.1,
        0.1,
        10.0,
    )


@requires_models
def test_detection_endpoint_returns_anomaly_explanation():
    r = client.post(
        "/api/v1/detection/analyze",
        json={"features": {"rst_count": 4, "Rate": 12.0}},
    )
    assert r.status_code == 200
    body = r.json()
    # Existing fields stay present.
    for key in (
        "malicious_probability",
        "classification",
        "anomaly_score",
        "reconstruction_error",
        "is_anomalous",
        "anomaly_score_threshold",
    ):
        assert key in body, key
    exp = body["anomaly_explanation"]
    assert exp["feature_space"] == "model_scaled"
    assert "not proof of attack" in exp["disclaimer"].lower()
    contributors = exp["top_contributors"]
    assert 0 < len(contributors) <= 5
    assert len({c["feature"] for c in contributors}) == len(contributors)
    for c in contributors:
        for key in ("feature", "input_value", "reconstructed_value", "squared_error", "contribution"):
            assert key in c, key
        assert 0.0 <= c["contribution"] <= 1.0
    for a, b in zip(contributors, contributors[1:]):
        assert a["squared_error"] >= b["squared_error"]


@requires_split
def test_detection_distinguishes_attack_from_benign_rows():
    import pandas as pd

    X = pd.read_parquet(X_TEST_PATH)
    y = pd.read_parquet(Y_TEST_PATH)
    label_col = y.columns[0]
    benign_idx = y.index[y[label_col] == "BenignTraffic"]
    attack_idx = y.index[y[label_col] != "BenignTraffic"]
    if len(benign_idx) == 0 or len(attack_idx) == 0:
        pytest.skip("split contains no benign or no attack rows")

    benign = X.loc[benign_idx[0]].to_dict()
    attack = X.loc[attack_idx[0]].to_dict()

    # POST /api/v1/detection/analyze accepts RAW dataset-space features only:
    # the endpoint (detection_service.analyze_raw ->
    # monitoring.feature_adapter.transform_feature_dict) applies the fitted
    # Phase 2 standardisation exactly once. X_test.parquet is stored ALREADY
    # SCALED (model-space), so posting those rows as-is would standardise them
    # a second time and corrupt the classification (benign row -> 0.78 /
    # MALICIOUS). Reconstruct the raw rows deterministically from the saved
    # scaler instead; the assertions below are unchanged.
    import joblib

    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    scaler = joblib.load(SCALER_PATH)
    feature_names = meta["feature_names"]

    def _unscale(row):
        raw = {}
        for i, name in enumerate(feature_names):
            raw[name] = float(row[name]) * float(scaler.scale_[i]) + float(scaler.mean_[i])
        return raw

    benign = _unscale(benign)
    attack = _unscale(attack)

    r_benign = client.post("/api/v1/detection/analyze", json={"features": benign})
    r_attack = client.post("/api/v1/detection/analyze", json={"features": attack})
    assert r_benign.status_code == 200
    assert r_attack.status_code == 200
    b = r_benign.json()
    a = r_attack.json()

    assert b["classification"] == "BENIGN"
    assert a["classification"] == "MALICIOUS"
    assert a["malicious_probability"] > b["malicious_probability"]
    assert a["initial_risk_score"] > b["initial_risk_score"]


def test_behaviour_endpoint_scores_scenarios_not_constants():
    r_normal = client.post(
        "/api/v1/behaviour/analyze", json={"scenario": "NORMAL_BEHAVIOUR", "features": {}}
    )
    r_suspicious = client.post(
        "/api/v1/behaviour/analyze",
        json={"scenario": "MULTI_FACTOR_SUSPICIOUS_BEHAVIOUR", "features": {}},
    )
    assert r_normal.status_code == 200
    assert r_suspicious.status_code == 200
    normal = r_normal.json()
    suspicious = r_suspicious.json()

    assert normal["category"] == "LOW"
    assert suspicious["behaviour_deviation_score"] > normal["behaviour_deviation_score"]
    assert suspicious["deviations"]["top_contributors"]


def test_behaviour_endpoint_scores_custom_features():
    payload = {
        "scenario": "CUSTOM",
        "features": {
            "file_count": 50,
            "bytes_read": 1000,
            "bytes_written": 1000,
            "data_volume": 1000,
            "connection_count": 12,
            "failed_login_count": 9,
            "destination_count": 4,
            "new_destination_count": 4,
            "access_frequency": 20,
            "duration": 1.0,
            "event_count": 40,
            "device_change": 0,
        },
    }
    r = client.post("/api/v1/behaviour/analyze", json=payload)
    assert r.status_code == 200
    body = r.json()
    assert body["deviations"]["scenario_id"] == "custom:CUSTOM"
    assert 0.0 <= body["behaviour_deviation_score"] <= 100.0


def test_behaviour_endpoint_rejects_invalid_feature_values():
    r = client.post(
        "/api/v1/behaviour/analyze",
        json={"scenario": "X", "features": {"file_count": -5}},
    )
    assert r.status_code == 422


def test_risk_endpoint_returns_explainability_fields():
    r = client.post(
        "/api/v1/risk/evaluate",
        json={
            "initial_risk_score": 62.0,
            "malicious_probability": 0.85,
            "anomaly_score": 0.4,
            "behaviour_deviation_score": 40.0,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["refined_risk_score"] == 74.0
    assert body["risk_category"] == "HIGH"
    assert body["decision"] == "BLOCK"
    assert isinstance(body["reasons"], list) and len(body["reasons"]) > 0
    assert isinstance(body["decision_trace"], dict) and body["decision_trace"]


def test_threats_endpoint_reads_shared_knowledge_base():
    r = client.get("/api/v1/threats")
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body["candidates"], list)
    assert isinstance(body["verified"], list)
    # The pre-Phase-13 service read a throwaway temp path on every call.
    from ml.threat_intelligence.knowledge_base import DEFAULT_TKB_PATH

    assert DEFAULT_TKB_PATH.name == "threat_knowledge_base.json"


def test_monitoring_invalid_transition_is_client_error_not_500():
    client.post("/api/v1/monitoring/stop")
    assert client.post("/api/v1/monitoring/start").status_code == 200
    assert client.post("/api/v1/monitoring/pause").status_code == 200

    r = client.post("/api/v1/monitoring/start")
    assert r.status_code == 400
    assert "invalid transition" in r.json()["detail"]

    r2 = client.post("/api/v1/monitoring/resume")
    assert r2.status_code == 200
    assert r2.json()["state"] == "RUNNING"

    r3 = client.post("/api/v1/monitoring/resume")
    assert r3.status_code == 400

    assert client.post("/api/v1/monitoring/stop").status_code == 200


def test_monitoring_full_lifecycle_via_api():
    client.post("/api/v1/monitoring/stop")
    assert client.post("/api/v1/monitoring/start").json()["state"] == "RUNNING"
    assert client.post("/api/v1/monitoring/pause").json()["state"] == "PAUSED"
    assert client.post("/api/v1/monitoring/resume").json()["state"] == "RUNNING"
    assert client.post("/api/v1/monitoring/stop").json()["state"] == "STOPPED"
    r = client.get("/api/v1/monitoring/status")
    assert r.status_code == 200
    assert r.json()["state"] == "STOPPED"
