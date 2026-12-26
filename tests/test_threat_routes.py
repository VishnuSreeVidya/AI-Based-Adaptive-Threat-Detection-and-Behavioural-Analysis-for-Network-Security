from __future__ import annotations

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import threat_service
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState

client = TestClient(app, raise_server_exceptions=False)


def _reset(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    threat_service._reset_kb_for_tests(kb)
    return kb


def _seed_candidate(kb: ThreatKnowledgeBase, candidate_id: str = "window:w-1") -> ThreatCandidate:
    cand = ThreatCandidate(
        candidate_id=candidate_id,
        source="monitoring_window",
        timestamp=1700000000.0,
        evidence={"window_id": candidate_id.replace("window:", ""), "detection_status": "SUSPICIOUS"},
        risk_scores={"refined_risk_score": 66.0},
        behaviour_scores={"behaviour_deviation_score": 20.0},
        features={},
        monitoring_window=candidate_id.replace("window:", ""),
        status=VerificationState.ANOMALY,
        max_risk=66.0,
        avg_risk=66.0,
    )
    kb.add_candidate(cand)
    kb.save()
    return cand


def test_get_threats_compatibility_empty(tmp_path):
    _reset(tmp_path)
    res = client.get("/api/v1/threats")
    assert res.status_code == 200
    body = res.json()
    assert body == {"candidates": [], "verified": []}


def test_get_threats_returns_recorded_candidate(tmp_path):
    kb = _reset(tmp_path)
    _seed_candidate(kb, "window:w-1")
    res = client.get("/api/v1/threats")
    assert res.status_code == 200
    body = res.json()
    assert len(body["candidates"]) == 1
    assert body["candidates"][0]["candidate_id"] == "window:w-1"
    assert body["candidates"][0]["status"] == "ANOMALY"
    assert body["verified"] == []


def test_post_review_under_review(tmp_path):
    kb = _reset(tmp_path)
    _seed_candidate(kb, "window:w-2")
    res = client.post(
        "/api/v1/threats/window:w-2/review",
        json={"action": "UNDER_REVIEW", "reason": "analyst review", "actor": "alice"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["candidate"]["status"] == "UNDER_REVIEW"
    assert body["review"]["action"] == "UNDER_REVIEW"
    assert body["review"]["previous_status"] == "ANOMALY"
    assert body["review"]["new_status"] == "UNDER_REVIEW"
    assert body["review"]["actor"] == "alice"


def test_post_review_verified_adds_to_verified(tmp_path):
    kb = _reset(tmp_path)
    _seed_candidate(kb, "window:w-3")
    res = client.post(
        "/api/v1/threats/window:w-3/review",
        json={"action": "VERIFIED_THREAT", "reason": "confirmed"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["candidate"]["status"] == "VERIFIED_THREAT"

    get_res = client.get("/api/v1/threats")
    data = get_res.json()
    assert len(data["verified"]) == 1
    assert data["verified"][0]["candidate_id"] == "window:w-3"


def test_post_review_rejected_and_benign(tmp_path):
    kb = _reset(tmp_path)
    _seed_candidate(kb, "window:w-r")
    res_r = client.post("/api/v1/threats/window:w-r/review", json={"action": "REJECTED", "reason": "fp"})
    assert res_r.status_code == 200
    assert res_r.json()["candidate"]["status"] == "REJECTED"

    _seed_candidate(kb, "window:w-b")
    res_b = client.post("/api/v1/threats/window:w-b/review", json={"action": "BENIGN", "reason": "safe"})
    assert res_b.status_code == 200
    assert res_b.json()["candidate"]["status"] == "BENIGN"


def test_post_review_missing_candidate_returns_404(tmp_path):
    _reset(tmp_path)
    res = client.post("/api/v1/threats/window:missing/review", json={"action": "UNDER_REVIEW", "reason": "x"})
    assert res.status_code == 404
    assert "candidate not found" in res.json()["detail"]


def test_post_review_invalid_action_and_empty_reason(tmp_path):
    kb = _reset(tmp_path)
    _seed_candidate(kb, "window:w-4")

    res_bad_action = client.post("/api/v1/threats/window:w-4/review", json={"action": "VERIFY", "reason": "x"})
    assert res_bad_action.status_code in (400, 422)

    res_empty = client.post("/api/v1/threats/window:w-4/review", json={"action": "UNDER_REVIEW", "reason": ""})
    assert res_empty.status_code in (400, 422)

    res_missing_reason = client.post("/api/v1/threats/window:w-4/review", json={"action": "UNDER_REVIEW"})
    assert res_missing_reason.status_code == 422
