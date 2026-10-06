from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from ml.risk.fuzzy_engine import RiskEngine
from ml.risk.validation import validate_prob, validate_anomaly_score

pytestmark = pytest.mark.skipif(
    not Path("data/models/known_threat_binary_rf.pkl").exists()
    or not Path("data/models/gcae_unknown_anomaly.pt").exists(),
    reason="Phase 3/4 artifacts not built",
)


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(resolution=2000)


def test_case_1_low_low(engine):
    res = engine.compute(0.0, 0.0)
    assert res.risk_level == "LOW"
    assert 0.0 <= res.risk_score <= 100.0


def test_case_2_low_high(engine):
    res = engine.compute(0.1, 0.9)
    assert res.risk_level == "HIGH"
    assert 0.0 <= res.risk_score <= 100.0


def test_case_3_high_low(engine):
    res = engine.compute(0.9, 0.1)
    assert res.risk_level == "HIGH"
    assert 0.0 <= res.risk_score <= 100.0


def test_case_4_high_high(engine):
    res = engine.compute(0.9, 0.9)
    assert res.risk_level == "HIGH"
    assert 0.0 <= res.risk_score <= 100.0


def test_case_5_medium_medium(engine):
    res = engine.compute(0.5, 0.5)
    assert res.risk_level in ("MEDIUM", "HIGH")
    assert 0.0 <= res.risk_score <= 100.0


def test_case_6_score_in_range(engine):
    rng = np.random.default_rng(123)
    for _ in range(50):
        p = rng.random()
        a = rng.random()
        r = engine.compute(p, a)
        assert 0.0 <= r.risk_score <= 100.0
        assert r.risk_level in ("LOW", "MEDIUM", "HIGH")


def test_case_7_category_always(engine):
    vals = [0.0, 0.25, 0.5, 0.75, 1.0]
    for p in vals:
        for a in vals:
            r = engine.compute(p, a)
            assert r.risk_level in ("LOW", "MEDIUM", "HIGH")


def test_case_8_boundaries(engine):
    for p in (0.0, 1.0):
        for a in (0.0, 1.0):
            r = engine.compute(p, a)
            assert 0.0 <= r.risk_score <= 100.0
            assert r.risk_level in ("LOW", "MEDIUM", "HIGH")


def test_case_9_nan_rejected():
    with pytest.raises(ValueError):
        validate_prob(float("nan"))
    with pytest.raises(ValueError):
        validate_anomaly_score(float("nan"))


def test_case_10_inf_rejected():
    with pytest.raises(ValueError):
        validate_prob(float("inf"))
    with pytest.raises(ValueError):
        validate_anomaly_score(float("-inf"))


def test_case_11_invalid_prob():
    with pytest.raises(ValueError):
        validate_prob(-0.1)
    with pytest.raises(ValueError):
        validate_prob(1.1)


def test_case_12_invalid_anom():
    with pytest.raises(ValueError):
        validate_anomaly_score(-1.0)
    with pytest.raises(ValueError):
        validate_anomaly_score(2.0)


def test_case_13_deterministic(engine):
    r1 = engine.compute(0.3, 0.8)
    r2 = engine.compute(0.3, 0.8)
    r3 = engine.compute(0.3, 0.8)
    assert r1.risk_score == r2.risk_score == r3.risk_score
    assert r1.risk_level == r2.risk_level == r3.risk_level


def test_case_14_explainability_fields(engine):
    r = engine.compute(0.6, 0.4)
    assert hasattr(r, "risk_factors")
    assert hasattr(r, "explanation")
    assert isinstance(r.risk_factors, list)
    assert len(r.risk_factors) > 0
    assert isinstance(r.explanation, str)


def test_case_15_main_contributor_logic(engine):
    r_both = engine.compute(0.8, 0.8)
    assert "both" in r_both.explanation or "known-threat" in r_both.explanation
    r_known = engine.compute(0.8, 0.2)
    assert "known-threat" in r_known.explanation
    r_anom = engine.compute(0.2, 0.8)
    assert "anomaly" in r_anom.explanation


def test_predictor_interface():
    from ml.risk.predict import RiskPredictor

    p = RiskPredictor()
    import pandas as pd

    row = p.threat.predict_one({f: 0.0 for f in p.threat.feature_names})
    res = p.predict_one({f: 0.0 for f in p.threat.feature_names})
    assert set(res.keys()) >= {
        "known_threat_probability",
        "anomaly_score",
        "risk_score",
        "risk_level",
        "risk_factors",
        "explanation",
    }


def test_edge_cases_more(engine):
    res = engine.compute(1.0, 1.0)
    assert res.risk_level == "HIGH"
    res = engine.compute(0.0, 1.0)
    assert res.risk_level == "HIGH"
    res = engine.compute(1.0, 0.0)
    assert res.risk_level == "HIGH"
    res = engine.compute(0.0, 0.0)
    assert res.risk_level == "LOW"
