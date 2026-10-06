from __future__ import annotations

import pytest

from ml.risk.refinement import compute_refined_risk, RefinementConfig
from ml.risk.decision import AdaptiveRiskDecision, DecisionConfig
from ml.risk.explainability import build_reasons, build_trace


def test_low_low():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=25, malicious_probability=0.1, anomaly_score=0.1, behaviour_deviation_score=5)
    assert res.decision == "ALLOW"
    assert 0 <= res.refined_risk_score <= 100


def test_low_high():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=25, malicious_probability=0.1, anomaly_score=0.1, behaviour_deviation_score=80)
    assert res.refined_risk_score > 25


def test_medium_medium():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=50, malicious_probability=0.3, anomaly_score=0.3, behaviour_deviation_score=40)
    assert 0 <= res.refined_risk_score <= 100


def test_high_low():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=80, malicious_probability=0.8, anomaly_score=0.2, behaviour_deviation_score=10)
    assert res.risk_category in ("MEDIUM", "HIGH")


def test_high_high():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=80, malicious_probability=0.9, anomaly_score=0.9, behaviour_deviation_score=90)
    assert res.decision == "BLOCK"


def test_in_range():
    d = AdaptiveRiskDecision()
    for ir in (0, 20, 50, 80, 100):
        for bd in (0, 20, 50, 80, 100):
            res = d.decide(ir, 0.1, 0.1, bd)
            assert 0 <= res.refined_risk_score <= 100


def test_adjustment_bounded():
    d = AdaptiveRiskDecision()
    res = d.decide(50, 0.1, 0.1, 100)
    assert res.behavioural_adjustment <= d.cfg.max_behavioural_adjustment + 1e-9


def test_low_med_high_decisions():
    d = AdaptiveRiskDecision()
    assert d.decide(10, 0.1, 0.1, 0).decision == "ALLOW"
    assert d.decide(50, 0.2, 0.2, 10).decision == "ALERT/VERIFY/RESTRICT"
    assert d.decide(90, 0.9, 0.9, 90).decision == "BLOCK"


def test_high_risk_blocks():
    d = AdaptiveRiskDecision()
    res = d.decide(75, 0.9, 0.8, 80)
    assert res.decision == "BLOCK"


def test_med_alert():
    d = AdaptiveRiskDecision()
    res = d.decide(40, 0.3, 0.3, 30)
    assert res.decision == "ALERT/VERIFY/RESTRICT"


def test_low_allow():
    d = AdaptiveRiskDecision()
    res = d.decide(10, 0.05, 0.05, 5)
    assert res.decision == "ALLOW"


def test_malicious_high_confidence():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=10, malicious_probability=0.95, anomaly_score=0.1, behaviour_deviation_score=0)
    assert res.reasons


def test_validations():
    d = AdaptiveRiskDecision()
    with pytest.raises(ValueError):
        d.decide(50, float('nan'), 0.1, 10)
    with pytest.raises(ValueError):
        d.decide(50, 0.1, float('inf'), 10)
    with pytest.raises(ValueError):
        d.decide(150, 0.1, 0.1, 10)


def test_deterministic():
    d = AdaptiveRiskDecision()
    r1 = d.decide(30, 0.2, 0.3, 40)
    r2 = d.decide(30, 0.2, 0.3, 40)
    assert r1.refined_risk_score == r2.refined_risk_score


def test_explanation():
    d = AdaptiveRiskDecision()
    res = d.decide(40, 0.8, 0.2, 20)
    assert res.reasons


def test_trace():
    d = AdaptiveRiskDecision()
    res = d.decide(40, 0.8, 0.2, 20)
    assert res.decision_trace


def test_malicious_not_allowed():
    d = AdaptiveRiskDecision()
    res = d.decide(initial_risk_score=10, malicious_probability=0.99, anomaly_score=0.5, behaviour_deviation_score=1)
    assert res.decision in ("ALERT/VERIFY/RESTRICT", "BLOCK")
