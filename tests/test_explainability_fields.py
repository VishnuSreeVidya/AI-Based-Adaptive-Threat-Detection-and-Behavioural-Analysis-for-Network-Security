"""Focused tests for the Step 4 explainability improvements.

Covers, without running any model inference or loading ML artifacts:

  * the deterministic high-confidence override reason
    (``ml.risk.explainability.build_override_reason`` + ``AdaptiveRiskDecision``);
  * the detection-service fields already computed by the pipeline
    (``benign_probability``, ``confidence``, ``reconstruction_error``,
    ``is_anomalous``, ``anomaly_score_threshold``) exercised with stand-in
    components so nothing is trained or loaded;
  * the ``DetectionResponse`` contract for the new optional fields;
  * ``feature_availability`` publication in the Behaviour Analysis Report.
"""

from __future__ import annotations

import pytest

from ml.risk.decision import AdaptiveRiskDecision, DecisionConfig
from ml.risk.explainability import build_override_reason

# ---------------------------------------------------------------------------
# 1. Deterministic override reason
# ---------------------------------------------------------------------------


def test_no_override_reason_when_no_condition_met():
    assert build_override_reason(0.5, 0.5, 10.0, 70.0) is None


def test_override_reason_boundaries():
    # Exactly 0.9 is NOT > 0.9 (no override from the probability branches),
    # while refined risk exactly at high_thresh DOES trigger (>=).
    assert build_override_reason(0.9, 0.1, 10.0, 70.0) is None
    assert "refined risk score" in build_override_reason(0.1, 0.1, 70.0, 70.0)


def test_override_reason_names_only_the_firing_trigger():
    mp_only = build_override_reason(0.95, 0.1, 10.0, 70.0)
    assert "malicious probability" in mp_only
    assert "anomaly score" not in mp_only
    assert "refined risk score" not in mp_only

    an_only = build_override_reason(0.1, 0.95, 10.0, 70.0)
    assert "anomaly score" in an_only
    assert "malicious probability" not in an_only

    rr_only = build_override_reason(0.1, 0.1, 85.0, 70.0)
    assert "refined risk score" in rr_only
    assert "malicious probability" not in rr_only


def test_override_reason_lists_all_firing_triggers():
    reason = build_override_reason(0.95, 0.95, 85.0, 70.0)
    assert "malicious probability" in reason
    assert "anomaly score" in reason
    assert "refined risk score" in reason


# ---------------------------------------------------------------------------
# 2. Decision override appends the reason (thresholds/outcomes unchanged)
# ---------------------------------------------------------------------------


def test_decision_override_reason_appended_and_in_trace():
    d = AdaptiveRiskDecision()
    res = d.decide(
        initial_risk_score=10,
        malicious_probability=0.95,
        anomaly_score=0.1,
        behaviour_deviation_score=0,
    )
    assert res.risk_category == "HIGH"
    assert res.decision == "BLOCK"
    assert any("high-confidence override" in r for r in res.reasons)
    assert any("high-confidence override" in r for r in res.decision_trace["reasons"])


def test_decision_override_reason_matches_trigger():
    d = AdaptiveRiskDecision()

    mp = d.decide(10, 0.95, 0.1, 0)
    assert any("malicious probability" in r for r in mp.reasons)
    assert not any("anomaly score" in r for r in mp.reasons)

    an = d.decide(10, 0.1, 0.95, 0)
    assert any("anomaly score" in r for r in an.reasons)
    assert not any("malicious probability" in r for r in an.reasons)


def test_decision_without_override_has_no_override_reason():
    d = AdaptiveRiskDecision()
    res = d.decide(10, 0.05, 0.05, 5)
    assert res.decision == "ALLOW"
    assert not any("high-confidence override" in r for r in res.reasons)


def test_decision_thresholds_unchanged():
    cfg = DecisionConfig()
    assert cfg.low_thresh == 30.0
    assert cfg.high_thresh == 70.0
    assert cfg.max_behavioural_adjustment == 30.0


# ---------------------------------------------------------------------------
# 3. Detection service publishes already-computed explainability fields
# ---------------------------------------------------------------------------


class _FakeClassifier:
    feature_names = ["f1"]

    def predict_one(self, sample):
        return {
            "predicted_binary_label": "MALICIOUS",
            "malicious_probability": 0.8,
            "benign_probability": 0.2,
            "confidence": 0.8,
            "threshold_used": 0.05,
        }


class _FakeNormalizer:
    def normalize(self, values):
        return [float(v) for v in values]


class _FakeAnomaly:
    feature_names = ["f1"]

    def __init__(self, threshold=0.09):
        self.threshold = threshold
        self.normalizer = _FakeNormalizer()

    def predict_one(self, sample):
        return {
            "reconstruction_error": 0.5,
            "anomaly_score": 0.9,
            "is_anomalous": True,
        }


def _install_fakes(monkeypatch, threshold=0.09):
    from backend.app.services import detection_service

    classifier = _FakeClassifier()
    anomaly = _FakeAnomaly(threshold=threshold)
    monkeypatch.setattr(
        detection_service,
        "_components",
        lambda: (classifier, anomaly, detection_service.RiskEngine()),
    )
    return detection_service


def test_analyze_publishes_already_computed_fields(monkeypatch):
    detection_service = _install_fakes(monkeypatch)
    out = detection_service.analyze({"f1": 1.0})

    assert out["benign_probability"] == pytest.approx(0.2)
    assert out["confidence"] == pytest.approx(0.8)
    assert out["reconstruction_error"] == pytest.approx(0.5)
    assert out["is_anomalous"] is True
    assert out["anomaly_score_threshold"] == pytest.approx(0.09)
    # Existing fields are untouched.
    assert out["malicious_probability"] == pytest.approx(0.8)
    assert out["classification"] == "MALICIOUS"


def test_analyze_non_finite_threshold_becomes_none(monkeypatch):
    detection_service = _install_fakes(monkeypatch, threshold=float("nan"))
    out = detection_service.analyze({"f1": 1.0})
    assert out["anomaly_score_threshold"] is None


# ---------------------------------------------------------------------------
# 4. DetectionResponse contract
# ---------------------------------------------------------------------------


def test_detection_response_exposes_optional_explainability_fields():
    from backend.app.api.schemas.detection import DetectionResponse

    base = DetectionResponse()
    assert base.benign_probability is None
    assert base.confidence is None
    assert base.reconstruction_error is None
    assert base.is_anomalous is None
    assert base.anomaly_score_threshold is None
    # Backward-compatible defaults for the pre-existing fields.
    assert base.malicious_probability == 0.0
    assert base.classification == "UNKNOWN"
    assert base.missing_feature_count == 0


# ---------------------------------------------------------------------------
# 5. feature_availability in the Behaviour Analysis Report
# ---------------------------------------------------------------------------


def test_report_publishes_feature_availability_when_present():
    from backend.app.services import monitoring_service as ms

    availability = {
        "total": 41,
        "derived_count": 30,
        "controlled_default_count": 11,
        "controlled_default_features": ["Header_Length", "Drate"],
        "default_policy": "train_median_impute_contract",
    }
    win = {
        "window_id": "ut-avail",
        "timestamp": 1700000000.0,
        "source_scenario": "TEST",
        "risk_category": "LOW",
        "refined_risk_score": 12.0,
        "feature_availability": availability,
    }

    report = ms.build_report(win)
    assert report["feature_availability"]["total"] == 41
    assert report["feature_availability"]["controlled_default_count"] == 11
    assert report["feature_availability"]["controlled_default_features"] == [
        "Header_Length",
        "Drate",
    ]


def test_report_feature_availability_empty_when_absent():
    from backend.app.services import monitoring_service as ms

    win = {"window_id": "ut-noavail", "timestamp": 0.0, "risk_category": "LOW"}
    report = ms.build_report(win)
    assert report["feature_availability"] == {}
