"""Stage 4 focused tests: linked controlled sandbox verification.

The controlled scenario execution is stubbed here with the exact behaviour
service response contract so these tests stay fast and never run a scenario.
A separate approved execution step can exercise the real fixture path.
"""

from __future__ import annotations

import copy
from typing import Any, Dict

import pytest
from fastapi.testclient import TestClient

from backend.app.main import app
from backend.app.services import monitoring_service as ms
from backend.app.services import sandbox_verification_service as svs
from backend.app.services import threat_service
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState
from monitoring.orchestrator import MonitoringOrchestrator

client = TestClient(app, raise_server_exceptions=False)


def _behaviour_result(score: float = 42.0, category: str = "MEDIUM") -> Dict[str, Any]:
    return {
        "behaviour_deviation_score": score,
        "category": category,
        "deviations": {
            "scenario_id": "HIGH_FILE_ACTIVITY",
            "top_contributors": [
                {"feature": "file_count", "contribution": 3.4},
                {"feature": "bytes_read", "contribution": 2.7},
            ],
            "feature_deviations": {
                "file_count": {
                    "baseline_mean": 1.6,
                    "current_value": 5.0,
                    "absolute_difference": 3.4,
                    "normalized_deviation": 3.05,
                },
                "bytes_read": {
                    "baseline_mean": 4.0,
                    "current_value": 50.0,
                    "absolute_difference": 46.0,
                    "normalized_deviation": 16.4,
                },
            },
        },
    }


def _seed_window(window_id: str) -> Dict[str, Any]:
    win = {
        "window_id": window_id,
        "timestamp": 1700000000.0,
        "risk_category": "MEDIUM",
        "refined_risk_score": 56.0,
        "detection_status": "SUSPICIOUS",
        "decision": "ALERT/VERIFY/RESTRICT",
    }
    ms.MON.results.append(win)
    return win


def _seed_candidate(kb: ThreatKnowledgeBase, candidate_id: str = "window:w-cand") -> ThreatCandidate:
    window_id = candidate_id.split(":", 1)[1] if ":" in candidate_id else candidate_id
    cand = ThreatCandidate(
        candidate_id=candidate_id,
        source="monitoring_window",
        timestamp=1700000000.0,
        evidence={"window_id": window_id, "detection_status": "SUSPICIOUS"},
        risk_scores={"refined_risk_score": 56.0},
        behaviour_scores={"behaviour_deviation_score": 20.0},
        features={},
        monitoring_window=window_id,
        status=VerificationState.ANOMALY,
    )
    kb.add_candidate(cand)
    kb.save()
    return cand


@pytest.fixture(autouse=True)
def isolate_stage4(tmp_path, monkeypatch):
    ms._halt_auto_thread()
    ms.MON.stop()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    ms.MON = MonitoringOrchestrator(analyzer=ms._analyze_and_store)
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    threat_service._reset_kb_for_tests(kb)
    calls = {"analyze": 0}

    def fake_analyze(req):
        calls["analyze"] += 1
        scenario = req.get("scenario")
        return _behaviour_result(
            42.0 if scenario == "NORMAL_BEHAVIOUR" else 73.0,
            "MEDIUM" if scenario == "NORMAL_BEHAVIOUR" else "HIGH",
        )

    monkeypatch.setattr(svs.behaviour_service, "analyze", fake_analyze)
    yield {"kb": kb, "calls": calls, "tmp_path": tmp_path}
    ms._halt_auto_thread()
    ms.MON.results.clear()
    ms.MON.events.clear()
    ms._WINDOW_PAYLOADS.clear()
    threat_service._reset_kb_for_tests(None)


def test_verify_using_monitoring_window_attaches_evidence(isolate_stage4):
    win = _seed_window("w-win")
    kb = isolate_stage4["kb"]

    out = svs.verify(window_id="w-win", scenario="HIGH_FILE_ACTIVITY")

    ev = out["evidence"]
    assert ev["window_id"] == "w-win"
    assert ev["candidate_id"] is None
    assert ev["scenario"] == "HIGH_FILE_ACTIVITY"
    assert ev["behaviour_deviation_score"] == 73.0
    assert ev["category"] == "HIGH"
    assert ev["evidence_type"] == "controlled_sandbox_simulation"
    assert "not malware execution" in ev["disclaimer"].lower()
    assert "not proof of an attack" in ev["disclaimer"].lower()
    assert ev["timestamp"] > 0
    assert ev["top_contributors"][0]["feature"] == "file_count"
    assert ev["feature_deviations"][0]["feature"] == "bytes_read"
    assert win["sandbox_verification"] == ev
    # No automatic candidate creation.
    assert kb.candidates == {}
    # Review report also carries the evidence.
    report = ms.build_report(win)
    assert report["sandbox_verification"] == ev


def test_verify_using_tkb_candidate_persists_and_links_window(isolate_stage4):
    kb = isolate_stage4["kb"]
    win = _seed_window("w-cand")
    cand = _seed_candidate(kb, "window:w-cand")

    out = svs.verify(candidate_id="window:w-cand", scenario="HIGH_DATA_VOLUME")

    assert out["window_id"] == "w-cand"
    assert out["candidate_id"] == "window:w-cand"
    ev = out["evidence"]
    assert ev["candidate_id"] == "window:w-cand"
    assert win["sandbox_verification"] == ev
    assert cand.status == VerificationState.ANOMALY
    assert kb.verified == []
    reloaded = ThreatKnowledgeBase(path=isolate_stage4["tmp_path"] / "tkb.json")
    saved = reloaded.candidates["window:w-cand"].evidence["sandbox_verification"]
    assert saved["scenario"] == "HIGH_DATA_VOLUME"
    assert saved["evidence_type"] == "controlled_sandbox_simulation"
    assert out["candidate"]["status"] == "ANOMALY"


def test_window_verify_attaches_to_existing_candidate(isolate_stage4):
    kb = isolate_stage4["kb"]
    win = _seed_window("w-both")
    cand = _seed_candidate(kb, "window:w-both")

    out = svs.verify(window_id="w-both")

    assert out["candidate_id"] == "window:w-both"
    assert out["evidence"]["candidate_id"] == "window:w-both"
    assert win["sandbox_verification"]["candidate_id"] == "window:w-both"
    assert "sandbox_verification" in cand.evidence


def test_missing_or_invalid_ids_are_rejected(isolate_stage4):
    with pytest.raises(svs.SandboxVerificationError):
        svs.verify()
    with pytest.raises(LookupError):
        svs.verify(window_id="w-missing")
    with pytest.raises(LookupError):
        svs.verify(candidate_id="window:missing")
    with pytest.raises(LookupError):
        svs.verify(window_id="w-missing", candidate_id="window:missing")


def test_unapproved_scenarios_are_rejected(isolate_stage4):
    _seed_window("w-safe")
    for bad in ("CUSTOM", "UNKNOWN_SCENARIO", "rm -rf", "NORMAL"):
        with pytest.raises(svs.SandboxVerificationError):
            svs.verify(window_id="w-safe", scenario=bad)
    assert isolate_stage4["calls"]["analyze"] == 0


def test_attach_sandbox_evidence_validates_and_keeps_safe_fields(isolate_stage4):
    kb = isolate_stage4["kb"]
    cand = _seed_candidate(kb, "window:w-safe-attach")
    good = {
        "window_id": "w-safe-attach",
        "candidate_id": "window:w-safe-attach",
        "scenario": "NORMAL_BEHAVIOUR",
        "behaviour_deviation_score": 18.64,
        "category": "LOW",
        "top_contributors": [{"feature": "file_count", "contribution": 1.0}],
        "feature_deviations": [{"feature": "file_count", "current_value": 2.0}],
        "timestamp": 1700000001.0,
        "evidence_type": "controlled_sandbox_simulation",
        "disclaimer": "Controlled sandbox simulation only.",
        "raw_payload": {"events": [1, 2, 3]},
    }
    out = threat_service.attach_sandbox_evidence("window:w-safe-attach", good)
    stored = cand.evidence["sandbox_verification"]
    assert stored["scenario"] == "NORMAL_BEHAVIOUR"
    assert "raw_payload" not in stored
    assert out["candidate"]["status"] == "ANOMALY"
    assert kb.verified == []
    with pytest.raises(ValueError):
        threat_service.attach_sandbox_evidence("window:w-safe-attach", {**good, "evidence_type": "real_malware"})
    with pytest.raises(LookupError):
        threat_service.attach_sandbox_evidence("window:missing", good)


def test_persistence_failure_rolls_back_candidate_and_skips_window(isolate_stage4, monkeypatch):
    kb = isolate_stage4["kb"]
    win = _seed_window("w-fail")
    cand = _seed_candidate(kb, "window:w-fail")
    before = copy.deepcopy(cand.evidence)

    def boom():
        raise OSError("disk full")

    monkeypatch.setattr(kb, "save", boom)
    with pytest.raises(OSError):
        svs.verify(window_id="w-fail")
    assert cand.evidence == before
    assert cand.status == VerificationState.ANOMALY
    assert "sandbox_verification" not in win


def test_api_verify_window_and_compatibility(isolate_stage4):
    _seed_window("w-api")
    r = client.post(
        "/api/v1/sandbox/verify",
        json={"window_id": "w-api", "scenario": "NORMAL_BEHAVIOUR"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["window_id"] == "w-api"
    assert body["evidence"]["evidence_type"] == "controlled_sandbox_simulation"

    # Existing behaviour endpoints keep their contracts.
    for path in ("/api/v1/behaviour/analyze", "/api/v1/behaviour/sandbox"):
        old = client.post(path, json={"scenario": "NORMAL_BEHAVIOUR", "features": {}})
        assert old.status_code == 200, old.text
        old_body = old.json()
        assert set(old_body) == {"behaviour_deviation_score", "category", "deviations"}

    assert client.post("/api/v1/sandbox/verify", json={}).status_code == 400
    assert client.post("/api/v1/sandbox/verify", json={"window_id": "w-api", "scenario": "CUSTOM"}).status_code == 400
    assert client.post("/api/v1/sandbox/verify", json={"window_id": "nope"}).status_code == 404
    assert client.post("/api/v1/sandbox/verify", json={"candidate_id": "window:nope"}).status_code == 404


def test_human_review_lifecycle_is_unchanged_after_evidence_attach(isolate_stage4):
    kb = isolate_stage4["kb"]
    _seed_window("w-review")
    _seed_candidate(kb, "window:w-review")
    svs.verify(window_id="w-review")
    assert kb.candidates["window:w-review"].status == VerificationState.ANOMALY
    assert kb.verified == []

    out = threat_service.review_candidate("window:w-review", "UNDER_REVIEW", "analyst checking")
    assert out["candidate"]["status"] == "UNDER_REVIEW"
    assert out["review"]["new_status"] == "UNDER_REVIEW"
    assert "sandbox_verification" in out["candidate"]["evidence"]
