"""Priority 2 focused tests: controlled feedback learning and provenance.

Only TKB / JSON file workflows are exercised here. No training, inference,
dataset loading or production data writes are performed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import learning_service, threat_service
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState

client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def isolate_learning_tkb(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    threat_service._reset_kb_for_tests(kb)
    yield kb
    threat_service._reset_kb_for_tests(None)


def _seed_candidate(
    kb: ThreatKnowledgeBase,
    candidate_id: str = "window:w-learn",
    status: VerificationState = VerificationState.VERIFIED_THREAT,
) -> ThreatCandidate:
    cand = ThreatCandidate(
        candidate_id=candidate_id,
        source="monitoring_window",
        timestamp=1700000000.0,
        evidence={
            "window_id": candidate_id.replace("window:", ""),
            "detection_status": "KNOWN ATTACK",
            "classification": "MALICIOUS",
            "risk_category": "HIGH",
            "decision": "BLOCK",
            "reasons": ["repeated failed connections"],
            "raw_payload": {"events": [1, 2, 3]},
            "features": {"secret_feature": 99.0},
            "sandbox_verification": {
                "window_id": candidate_id.replace("window:", ""),
                "scenario": "NORMAL_BEHAVIOUR",
                "evidence_type": "controlled_sandbox_simulation",
                "behaviour_deviation_score": 18.64,
                "category": "LOW",
                "disclaimer": "Controlled sandbox simulation only.",
                "raw_payload": "must-not-persist",
            },
        },
        risk_scores={
            "refined_risk_score": 91.3,
            "malicious_probability": 0.9,
            "anomaly_score": 0.4,
        },
        behaviour_scores={
            "behaviour_deviation_score": 40.0,
            "behaviour_category": "MEDIUM",
            "top_contributors": [
                {"feature": "connection_count", "contribution": 1.4}
            ],
        },
        # Possibly incomplete/unsafe placeholder; never copied into learning files.
        features={"raw_feature": "must-not-persist", "connection_count": 99.0},
        monitoring_window=candidate_id.replace("window:", ""),
        status=status,
        max_risk=91.3,
        avg_risk=91.3,
    )
    kb.add_candidate(cand)
    kb.save()
    return cand


def _approve(candidate_id: str = "window:w-learn", **overrides):
    body = {"reason": "confirmed malicious pattern", "actor": "analyst-alice"}
    body.update(overrides)
    return client.post(
        f"/api/v1/threats/{candidate_id}/approve-for-learning", json=body
    )


def _files(root: Path):
    if not root.exists():
        return []
    return sorted(p.name for p in root.iterdir())


def test_learning_history_is_empty_before_any_approval(tmp_path):
    res = client.get("/api/v1/threats/learning")
    assert res.status_code == 200
    body = res.json()
    assert body["latest_version"] == 0
    assert body["approval_count"] == 0
    assert body["approved_candidate_ids"] == []
    assert body["approvals"] == []
    assert body["retraining_performed"] is False
    assert not Path(learning_service.learning_dir).exists()


def test_only_verified_threat_candidates_can_be_approved(tmp_path):
    kb = threat_service.get_kb()
    for i, status in enumerate(
        [
            VerificationState.ANOMALY,
            VerificationState.THREAT_CANDIDATE,
            VerificationState.UNDER_REVIEW,
            VerificationState.REJECTED,
            VerificationState.BENIGN,
        ]
    ):
        cid = f"window:not-eligible-{i}"
        _seed_candidate(kb, candidate_id=cid, status=status)
        res = _approve(cid)
        assert res.status_code == 400, (status, res.text)
        assert "VERIFIED_THREAT" in res.json()["detail"]
    assert _files(Path(learning_service.learning_dir)) == []

    missing = _approve("window:does-not-exist")
    assert missing.status_code == 404
    assert "candidate not found" in missing.json()["detail"]


def test_approval_requires_reason_and_actor(tmp_path):
    kb = threat_service.get_kb()
    _seed_candidate(kb)

    missing_reason = client.post(
        "/api/v1/threats/window:w-learn/approve-for-learning",
        json={"actor": "alice"},
    )
    assert missing_reason.status_code == 422
    missing_actor = client.post(
        "/api/v1/threats/window:w-learn/approve-for-learning",
        json={"reason": "confirmed"},
    )
    assert missing_actor.status_code == 422

    for body in (
        {"reason": "   ", "actor": "alice"},
        {"reason": "confirmed", "actor": "   "},
        {"reason": "confirmed", "actor": ""},
    ):
        res = client.post(
            "/api/v1/threats/window:w-learn/approve-for-learning", json=body
        )
        assert res.status_code in (400, 422), (body, res.text)
    assert _files(Path(learning_service.learning_dir)) == []


def test_approve_writes_safe_versioned_extension_and_provenance_index(tmp_path):
    kb = threat_service.get_kb()
    _seed_candidate(kb)
    root = Path(learning_service.learning_dir)

    res = _approve()
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["approved"] is True
    assert body["candidate_id"] == "window:w-learn"
    assert body["extension_version"] == 1
    assert body["extension_file"] == "extension_v1.json"
    assert body["retraining_performed"] is False
    assert body["approval"]["candidate_id"] == "window:w-learn"
    assert body["approval"]["extension_version"] == 1
    assert body["approval"]["actor"] == "analyst-alice"
    assert body["approval"]["reason"] == "confirmed malicious pattern"
    assert body["approval"]["verification_status"] == "VERIFIED_THREAT"

    record = body["record"]
    assert record["record_type"] == "approved_threat_pattern"
    assert record["candidate_id"] == "window:w-learn"
    assert record["source"] == "monitoring_window"
    assert record["timestamp"] == 1700000000.0
    assert record["tkb_verification_status"] == "VERIFIED_THREAT"
    assert record["actor"] == "analyst-alice"
    assert record["reason"] == "confirmed malicious pattern"
    assert record["review"]["actor"] == "analyst-alice"
    assert record["review"]["reason"] == "confirmed malicious pattern"
    assert record["extension_version"] == 1
    assert record["risk_scores"]["refined_risk_score"] == 91.3
    assert record["behaviour_scores"]["behaviour_deviation_score"] == 40.0
    assert record["evidence"]["window_id"] == "w-learn"
    assert record["evidence"]["sandbox_verification"]["evidence_type"] == (
        "controlled_sandbox_simulation"
    )
    provenance = record["provenance"]
    assert provenance["candidate_id"] == "window:w-learn"
    assert provenance["tkb_verification_status"] == "VERIFIED_THREAT"
    assert provenance["reviewer_actor"] == "analyst-alice"
    assert provenance["review_reason"] == "confirmed malicious pattern"
    assert provenance["extension_version"] == 1
    assert provenance["retraining_performed"] is False
    assert provenance["training_vector_included"] is False

    extension_path = root / "extension_v1.json"
    index_path = root / "learning_index.json"
    assert extension_path.exists()
    assert index_path.exists()
    assert _files(root) == ["extension_v1.json", "learning_index.json"]

    extension_text = extension_path.read_text(encoding="utf-8")
    assert "must-not-persist" not in extension_text
    assert "raw_payload" not in extension_text
    assert "secret_feature" not in extension_text
    ext = json.loads(extension_text)
    assert ext["dataset_extension_version"] == 1
    assert ext["retraining_performed"] is False
    assert ext["num_records"] == 1
    assert ext["records"][0]["candidate_id"] == "window:w-learn"
    assert "features" not in ext["records"][0]

    index = json.loads(index_path.read_text(encoding="utf-8"))
    assert index["latest_version"] == 1
    assert index["retraining_performed"] is False
    assert index["approved_candidate_ids"] == ["window:w-learn"]
    assert index["approvals"][0]["extension_version"] == 1
    assert index["approvals"][0]["actor"] == "analyst-alice"
    assert index["approvals"][0]["reason"] == "confirmed malicious pattern"

    history = client.get("/api/v1/threats/learning")
    assert history.status_code == 200
    data = history.json()
    assert data["latest_version"] == 1
    assert data["retraining_performed"] is False
    assert data["approval_count"] == 1
    assert data["approved_candidate_ids"] == ["window:w-learn"]
    assert data["extension_files"] == ["extension_v1.json"]
    assert data["approvals"][0]["actor"] == "analyst-alice"
    assert data["approvals"][0]["reason"] == "confirmed malicious pattern"

    # Existing TKB review status and verified list are unchanged by approval.
    assert kb.candidates["window:w-learn"].status == VerificationState.VERIFIED_THREAT
    assert kb.verified == []


def test_review_then_approval_keeps_review_lifecycle_unchanged(tmp_path):
    kb = threat_service.get_kb()
    _seed_candidate(kb, candidate_id="window:w-life", status=VerificationState.ANOMALY)

    review = client.post(
        "/api/v1/threats/window:w-life/review",
        json={"action": "VERIFIED_THREAT", "reason": "human confirmed", "actor": "bob"},
    )
    assert review.status_code == 200, review.text
    assert review.json()["candidate"]["status"] == "VERIFIED_THREAT"

    res = _approve("window:w-life", reason="approved for extension", actor="bob")
    assert res.status_code == 200, res.text
    assert res.json()["candidate_id"] == "window:w-life"
    assert kb.candidates["window:w-life"].status == VerificationState.VERIFIED_THREAT
    assert len(kb.verified) == 1


def test_duplicate_approval_is_rejected(tmp_path):
    kb = threat_service.get_kb()
    _seed_candidate(kb)
    first = _approve()
    assert first.status_code == 200, first.text

    second = _approve(reason="duplicate attempt", actor="other-actor")
    assert second.status_code == 409
    assert "already been approved" in second.json()["detail"]

    root = Path(learning_service.learning_dir)
    assert _files(root) == ["extension_v1.json", "learning_index.json"]
    index = json.loads((root / "learning_index.json").read_text(encoding="utf-8"))
    assert index["latest_version"] == 1
    assert len(index["approvals"]) == 1
    assert index["approved_candidate_ids"] == ["window:w-learn"]
    assert index["approvals"][0]["actor"] == "analyst-alice"


def test_extension_write_failure_leaves_no_partial_state(tmp_path, monkeypatch):
    kb = threat_service.get_kb()
    _seed_candidate(kb)
    root = Path(learning_service.learning_dir)

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(learning_service.os, "replace", boom)
    res = _approve()
    assert res.status_code == 500
    assert "failed" in res.json()["detail"].lower()
    assert _files(root) == []
    assert client.get("/api/v1/threats/learning").json()["approval_count"] == 0


def test_index_write_failure_rolls_back_new_extension(tmp_path, monkeypatch):
    kb = threat_service.get_kb()
    _seed_candidate(kb)
    root = Path(learning_service.learning_dir)
    original_replace = learning_service.os.replace
    calls = {"count": 0}

    def fail_second(src, dst):
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("index write failed")
        return original_replace(src, dst)

    monkeypatch.setattr(learning_service.os, "replace", fail_second)
    res = _approve()
    assert res.status_code == 500
    assert _files(root) == []
    assert client.get("/api/v1/threats/learning").json()["approval_count"] == 0


def test_malformed_learning_index_is_reported_safely(tmp_path):
    root = Path(learning_service.learning_dir)
    root.mkdir(parents=True, exist_ok=True)
    (root / "learning_index.json").write_text("{not valid json", encoding="utf-8")
    res = client.get("/api/v1/threats/learning")
    assert res.status_code == 500
    assert "malformed" in res.json()["detail"].lower()
