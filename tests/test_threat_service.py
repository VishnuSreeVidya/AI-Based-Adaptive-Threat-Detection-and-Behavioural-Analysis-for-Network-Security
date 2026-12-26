from __future__ import annotations

import json
import threading
from pathlib import Path

from backend.app.services import threat_service
from backend.app.services.threat_service import (
    _reset_kb_for_tests,
    build_window_candidate,
    get_kb,
    is_candidate_eligible,
    list_threats,
    record_window_candidate,
)
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState


def _reset(tmp_path: Path) -> ThreatKnowledgeBase:
    kb = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    _reset_kb_for_tests(kb)
    return kb


def _payload(**overrides):
    base = {
        "window_id": "w-100",
        "timestamp": 1700000000.0,
        "activity_id": "ACT-1",
        "source_scenario": "NORMAL",
        "features": {"total_packets": 10},  # raw-ish window payload; must not be stored
        "events": [{"type": "FLOW"}],      # raw telemetry; must not be stored
    }
    base.update(overrides)
    return base


def _result(**overrides):
    base = {
        "window_id": "w-100",
        "timestamp": 1700000000.0,
        "classification": "BENIGN",
        "malicious_probability": 0.1,
        "anomaly_score": 0.01,
        "initial_risk_score": 10.0,
        "initial_risk_category": "LOW",
        "refined_risk_score": 12.0,
        "risk_category": "LOW",
        "detection_status": "NORMAL",
        "decision": "ALLOW",
        "reasons": ["no strong threat indicators"],
        "behaviour_deviation_score": 1.0,
        "behaviour_category": "LOW",
        "behaviour_top_contributors": [{"feature": "event_count", "deviation": 0.1}],
        "missing_feature_count": 2,
        "feature_availability": {
            "total_contract_features": 41,
            "provided_feature_count": 39,
            "missing_feature_count": 2,
            "defaulted_feature_count": 0,
            "coverage_ratio": 0.9512,
            "has_model_features": True,
        },
        "decision_trace": {"internal": "verbose"},  # must not be stored
        "behaviour_features": {"event_count": 5},    # must not be stored
        "behaviour_feature_deviations": {"event_count": 1.0},  # must not be stored
    }
    base.update(overrides)
    return base


def test_shared_kb_instance_reused(tmp_path):
    kb = _reset(tmp_path)
    assert get_kb() is kb
    assert get_kb() is kb
    # list_threats reads the same shared instance
    kb.add_candidate(build_window_candidate(_payload(), _result(detection_status="SUSPICIOUS", risk_category="MEDIUM", decision="ALERT/VERIFY/RESTRICT")))
    out = list_threats()
    assert len(out["candidates"]) == 1
    assert out["verified"] == []


def test_concurrent_get_kb_initialization_is_safe(tmp_path):
    # Use a fresh module-global state, then initialize concurrently.
    _reset_kb_for_tests(None)
    # Point default-created KBs to a temp path by injecting after race is not possible;
    # instead verify concurrent calls return one instance.
    instances = []
    barrier = threading.Barrier(5)

    def worker():
        barrier.wait()
        instances.append(get_kb())

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(instances) == 5
    first = instances[0]
    assert all(i is first for i in instances)
    # cleanup: isolate from real default path
    _reset(tmp_path)


def test_is_candidate_eligible_cases():
    # A bare SUSPICIOUS status is not sufficient. A NORMAL activity can have
    # behaviour category MEDIUM while refined risk is LOW and decision ALLOW.
    assert is_candidate_eligible(_result(detection_status="SUSPICIOUS")) is False
    assert is_candidate_eligible(_result(detection_status="SUSPICIOUS", risk_category="MEDIUM")) is True
    assert is_candidate_eligible(_result(detection_status="SUSPICIOUS", decision="ALERT/VERIFY/RESTRICT")) is True
    assert is_candidate_eligible(_result(detection_status="KNOWN ATTACK")) is True
    assert is_candidate_eligible(_result(detection_status="ANOMALOUS")) is True
    assert is_candidate_eligible(_result(classification="MALICIOUS")) is True
    assert is_candidate_eligible(_result(risk_category="MEDIUM")) is True
    assert is_candidate_eligible(_result(risk_category="HIGH")) is True
    assert is_candidate_eligible(_result(decision="ALERT/VERIFY/RESTRICT")) is True
    assert is_candidate_eligible(_result(decision="BLOCK")) is True

    # Normal benign/LOW is not eligible, even when behaviour is MEDIUM.
    assert is_candidate_eligible(_result()) is False
    assert is_candidate_eligible(_result(detection_status="NORMAL", classification="BENIGN", risk_category="LOW", decision="ALLOW")) is False
    assert is_candidate_eligible(
        _result(
            detection_status="SUSPICIOUS",
            classification="BENIGN",
            risk_category="LOW",
            decision="ALLOW",
            behaviour_category="MEDIUM",
            refined_risk_score=20.5,
        )
    ) is False


def test_build_window_candidate_deterministic_id_and_safe_fields(tmp_path):
    _reset(tmp_path)
    cand = build_window_candidate(_payload(window_id="w-42"), _result(detection_status="SUSPICIOUS", risk_category="MEDIUM", decision="ALERT/VERIFY/RESTRICT", refined_risk_score=56.9))
    assert cand is not None
    assert cand.candidate_id == "window:w-42"
    assert cand.monitoring_window == "w-42"
    assert cand.source == "monitoring_window"
    assert cand.status == VerificationState.ANOMALY

    d = cand.to_dict()
    evidence = d["evidence"]
    assert evidence["window_id"] == "w-42"
    assert evidence["activity_id"] == "ACT-1"
    assert evidence["source_scenario"] == "NORMAL"
    assert evidence["detection_status"] == "SUSPICIOUS"
    assert evidence["classification"] == "BENIGN"
    assert evidence["decision"] == "ALERT/VERIFY/RESTRICT"
    assert evidence["risk_category"] == "MEDIUM"
    assert evidence["reasons"] == ["no strong threat indicators"]
    assert evidence["missing_feature_count"] == 2
    assert evidence["feature_availability"]["total_contract_features"] == 41
    assert evidence["feature_availability"]["coverage_ratio"] == 0.9512

    # Safe summaries only: no raw telemetry/events/feature vectors/verbose traces.
    assert "events" not in evidence
    assert "features" not in evidence
    assert "decision_trace" not in evidence
    assert "behaviour_features" not in evidence
    assert "behaviour_feature_deviations" not in evidence
    assert d["features"] == {}
    assert "event_count" not in str(d["features"])

    assert d["risk_scores"]["refined_risk_score"] == 56.9
    assert d["risk_scores"]["malicious_probability"] == 0.1
    assert d["behaviour_scores"]["behaviour_deviation_score"] == 1.0
    assert d["behaviour_scores"]["behaviour_category"] == "LOW"
    assert d["behaviour_scores"]["top_contributors"][0]["feature"] == "event_count"


def test_record_window_candidate_skips_ineligible_and_does_not_persist(tmp_path):
    kb = _reset(tmp_path)
    out = record_window_candidate(_payload(window_id="w-clean"), _result())
    assert out is None
    assert kb.candidates == {}
    assert not (tmp_path / "tkb.json").exists()


def test_record_window_candidate_creates_and_persists_eligible(tmp_path):
    kb = _reset(tmp_path)
    out = record_window_candidate(
        _payload(window_id="w-1"),
        _result(detection_status="KNOWN ATTACK", classification="MALICIOUS", risk_category="HIGH", decision="BLOCK", refined_risk_score=91.0),
    )
    assert out is not None
    assert out["candidate_id"] == "window:w-1"
    assert out["status"] == VerificationState.ANOMALY.value
    assert "window:w-1" in kb.candidates
    # Persisted to disk (shared KB path).
    reloaded = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    assert "window:w-1" in reloaded.candidates


def test_record_window_candidate_duplicate_uses_upsert_no_auto_verification(tmp_path):
    kb = _reset(tmp_path)
    first = record_window_candidate(
        _payload(window_id="w-dup", timestamp=1700000000.0),
        _result(detection_status="SUSPICIOUS", risk_category="MEDIUM", decision="ALERT/VERIFY/RESTRICT", refined_risk_score=55.0),
    )
    second = record_window_candidate(
        _payload(window_id="w-dup", timestamp=1700000060.0),
        _result(detection_status="KNOWN ATTACK", classification="MALICIOUS", risk_category="HIGH", decision="BLOCK", refined_risk_score=92.0),
    )
    assert first is not None and second is not None
    assert len(kb.candidates) == 1
    cand = kb.candidates["window:w-dup"]
    assert cand.observation_count == 2
    assert cand.max_risk == 92.0
    # No automatic verification / no status promotion.
    assert cand.status == VerificationState.ANOMALY
    assert kb.verified == []


def test_record_window_candidate_persistence_failure_does_not_propagate(tmp_path, monkeypatch):
    kb = _reset(tmp_path)

    def boom():
        raise OSError("disk full")

    monkeypatch.setattr(kb, "save", boom)
    # Should not raise.
    out = record_window_candidate(
        _payload(window_id="w-fail"),
        _result(detection_status="ANOMALOUS", risk_category="HIGH", decision="BLOCK", refined_risk_score=88.0),
    )
    # Candidate was added in-memory but save failed; function still returns safely.
    assert out is None or isinstance(out, dict)


def test_candidate_evidence_keeps_compact_anomaly_explanation(tmp_path):
    kb = _reset(tmp_path)
    contributors = [
        {
            "feature": f"f{i}",
            "input_value": float(i),
            "reconstructed_value": 0.0,
            "squared_error": float(i * i),
            "contribution": 0.1,
            "raw_vector": [1, 2, 3],
        }
        for i in range(1, 7)
    ]
    explanation = {
        "feature_space": "model_scaled",
        "total_squared_error": 91.0,
        "top_contributors": contributors,
        "disclaimer": "Anomaly is not proof of attack.",
        "raw_features": {"secret": 1},
    }
    out = record_window_candidate(
        _payload(window_id="w-anom"),
        _result(
            window_id="w-anom",
            detection_status="ANOMALOUS",
            classification="BENIGN",
            risk_category="HIGH",
            decision="BLOCK",
            refined_risk_score=90.0,
            anomaly_explanation=explanation,
        ),
    )
    assert out is not None
    ev = out["evidence"]["anomaly_explanation"]
    assert ev["feature_space"] == "model_scaled"
    assert "not proof of attack" in ev["disclaimer"].lower()
    assert ev["total_squared_error"] == 91.0
    assert len(ev["top_contributors"]) == 5
    assert "raw_features" not in ev
    for c in ev["top_contributors"]:
        assert "raw_vector" not in c
        assert set(c) <= {
            "feature",
            "input_value",
            "reconstructed_value",
            "squared_error",
            "contribution",
        }
    # Persisted and reloadable.
    reloaded = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    assert "window:w-anom" in reloaded.candidates
    saved = reloaded.candidates["window:w-anom"].evidence["anomaly_explanation"]
    assert saved["top_contributors"][0]["feature"] == "f1"
    assert len(saved["top_contributors"]) == 5


def test_build_window_candidate_returns_none_without_window_id(tmp_path):
    _reset(tmp_path)
    assert build_window_candidate(_payload(window_id=""), _result(window_id="", detection_status="SUSPICIOUS")) is None
    assert build_window_candidate({}, {}) is None

def _seed_candidate(tmp_path, candidate_id="window:w-100", status=VerificationState.ANOMALY):
    kb = _reset(tmp_path)
    cand = ThreatCandidate(
        candidate_id=candidate_id,
        source="monitoring_window",
        timestamp=1700000000.0,
        evidence={"window_id": candidate_id.replace("window:", "")},
        risk_scores={"refined_risk_score": 77.0},
        behaviour_scores={"behaviour_deviation_score": 12.0},
        features={},
        monitoring_window=candidate_id.replace("window:", ""),
        status=status,
        max_risk=77.0,
        avg_risk=77.0,
    )
    kb.add_candidate(cand)
    kb.save()
    return kb, cand


def test_review_candidate_under_review_persists_and_audits(tmp_path):
    kb, _ = _seed_candidate(tmp_path)
    out = threat_service.review_candidate("window:w-100", "UNDER_REVIEW", "analyst checking", actor="alice")

    assert out["candidate"]["status"] == "UNDER_REVIEW"
    assert out["review"]["previous_status"] == "ANOMALY"
    assert out["review"]["new_status"] == "UNDER_REVIEW"
    assert out["review"]["reason"] == "analyst checking"
    assert out["review"]["actor"] == "alice"
    assert out["review"]["audit"]["event_type"] == "candidate.review.under_review"
    assert kb.candidates["window:w-100"].status == VerificationState.UNDER_REVIEW

    reloaded = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    assert reloaded.candidates["window:w-100"].status == VerificationState.UNDER_REVIEW


def test_review_candidate_verified_adds_to_verified_kb(tmp_path):
    kb, _ = _seed_candidate(tmp_path)
    out = threat_service.review_candidate("window:w-100", "VERIFIED_THREAT", "confirmed malicious")

    assert out["candidate"]["status"] == "VERIFIED_THREAT"
    assert len(kb.verified) == 1
    assert kb.verified[0]["candidate_id"] == "window:w-100"
    assert kb.verified[0]["status"] == "VERIFIED_THREAT"

    reloaded = ThreatKnowledgeBase(path=tmp_path / "tkb.json")
    assert len(reloaded.verified) == 1
    assert reloaded.verified[0]["candidate_id"] == "window:w-100"
    assert reloaded.candidates["window:w-100"].status == VerificationState.VERIFIED_THREAT


def test_review_candidate_rejected_and_benign_persist(tmp_path):
    kb, _ = _seed_candidate(tmp_path, candidate_id="window:w-r")
    out_r = threat_service.review_candidate("window:w-r", "REJECTED", "false positive")
    assert out_r["candidate"]["status"] == "REJECTED"
    assert kb.verified == []

    kb2, _ = _seed_candidate(tmp_path, candidate_id="window:w-b")
    # reset kept same path? _seed_candidate resets kb; use separate path by resetting manually
    kb2 = ThreatKnowledgeBase(path=tmp_path / "tkb2.json")
    threat_service._reset_kb_for_tests(kb2)
    cand = ThreatCandidate.new("monitoring_window", evidence={"window_id": "w-b"})
    cand.candidate_id = "window:w-b"
    cand.monitoring_window = "w-b"
    kb2.add_candidate(cand)
    kb2.save()
    out_b = threat_service.review_candidate("window:w-b", "BENIGN", "known safe")
    assert out_b["candidate"]["status"] == "BENIGN"
    assert kb2.verified == []


def test_review_candidate_missing_candidate_raises_lookup_error(tmp_path):
    _reset(tmp_path)
    try:
        threat_service.review_candidate("window:nope", "UNDER_REVIEW", "reason")
        assert False, "expected LookupError"
    except LookupError as exc:
        assert "candidate not found" in str(exc)


def test_review_candidate_invalid_action_and_empty_reason(tmp_path):
    _seed_candidate(tmp_path)
    try:
        threat_service.review_candidate("window:w-100", "NOPE", "reason")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "invalid review action" in str(exc)

    try:
        threat_service.review_candidate("window:w-100", "UNDER_REVIEW", "   ")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "reason is required" in str(exc)

    try:
        threat_service.review_candidate("", "UNDER_REVIEW", "reason")
        assert False, "expected ValueError"
    except ValueError as exc:
        assert "candidate_id is required" in str(exc)


def test_review_candidate_persistence_failure_does_not_report_success(tmp_path, monkeypatch):
    kb, cand = _seed_candidate(tmp_path)
    before_status = cand.status

    def boom():
        raise OSError("disk full")

    monkeypatch.setattr(kb, "save", boom)
    try:
        threat_service.review_candidate("window:w-100", "VERIFIED_THREAT", "confirmed")
        assert False, "expected persistence failure"
    except OSError as exc:
        assert "disk full" in str(exc)

    # No silent success result was returned; in-memory state may have changed,
    # but caller received the error (not a success response).
    audit = threat_service.get_audit_log().to_list()
    assert audit == []


def test_ordinary_recording_never_invokes_verification(tmp_path, monkeypatch):
    _reset(tmp_path)
    called = {"verify": 0}

    def spy_verify(self, cand, reason=""):
        called["verify"] += 1
        return original(self, cand, reason=reason)

    from ml.threat_intelligence.verification import VerificationEngine
    original = VerificationEngine.verify
    monkeypatch.setattr(VerificationEngine, "verify", spy_verify)

    out = record_window_candidate(
        _payload(window_id="w-auto"),
        _result(detection_status="KNOWN ATTACK", classification="MALICIOUS", risk_category="HIGH", decision="BLOCK", refined_risk_score=99.0),
    )
    assert out is not None
    assert out["status"] == VerificationState.ANOMALY.value
    assert called["verify"] == 0

def test_review_candidate_failed_save_under_review_restores_status(tmp_path, monkeypatch):
    kb, cand = _seed_candidate(tmp_path, candidate_id='window:w-ur-fail', status=VerificationState.ANOMALY)
    original_status = cand.status

    def boom():
        raise OSError('disk full')

    monkeypatch.setattr(kb, 'save', boom)

    try:
        threat_service.review_candidate('window:w-ur-fail', 'UNDER_REVIEW', 'checking')
        assert False, 'expected persistence failure'
    except OSError:
        pass

    assert cand.status == original_status
    assert kb.candidates['window:w-ur-fail'].status == original_status
    assert threat_service.get_audit_log().to_list() == []


def test_review_candidate_failed_save_verified_restores_status_and_verified_list(tmp_path, monkeypatch):
    kb, cand = _seed_candidate(tmp_path, candidate_id='window:w-v-fail', status=VerificationState.ANOMALY)
    original_status = cand.status
    original_verified = list(kb.verified)

    def boom():
        raise OSError('disk full')

    monkeypatch.setattr(kb, 'save', boom)

    try:
        threat_service.review_candidate('window:w-v-fail', 'VERIFIED_THREAT', 'confirmed')
        assert False, 'expected persistence failure'
    except OSError:
        pass

    assert cand.status == original_status
    assert kb.candidates['window:w-v-fail'].status == original_status
    assert kb.verified == original_verified
    assert threat_service.get_audit_log().to_list() == []


def test_review_candidate_failed_verification_leaves_no_partial_state(tmp_path, monkeypatch):
    kb, cand = _seed_candidate(tmp_path, candidate_id='window:w-vf', status=VerificationState.ANOMALY)
    original_status = cand.status
    original_verified = list(kb.verified)

    def bad_verify(self, candidate, reason=''):
        # simulate partial mutation before failure
        candidate.status = VerificationState.VERIFIED_THREAT
        raise RuntimeError('verification exploded')

    from ml.threat_intelligence.verification import VerificationEngine
    monkeypatch.setattr(VerificationEngine, 'verify', bad_verify)

    try:
        threat_service.review_candidate('window:w-vf', 'VERIFIED_THREAT', 'confirmed')
        assert False, 'expected verification failure'
    except RuntimeError as exc:
        assert 'verification exploded' in str(exc)

    assert cand.status == original_status
    assert kb.verified == original_verified
    assert threat_service.get_audit_log().to_list() == []
    # no persisted success artifact
    reloaded = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    assert reloaded.candidates['window:w-vf'].status == original_status
    assert reloaded.verified == []


def test_review_candidate_successful_verification_persists_and_audits(tmp_path):
    kb, _ = _seed_candidate(tmp_path, candidate_id='window:w-v-ok', status=VerificationState.ANOMALY)
    out = threat_service.review_candidate('window:w-v-ok', 'VERIFIED_THREAT', 'confirmed by analyst', actor='analyst1')

    assert out['candidate']['status'] == 'VERIFIED_THREAT'
    assert out['review']['new_status'] == 'VERIFIED_THREAT'
    assert out['review']['previous_status'] == 'ANOMALY'
    assert out['review']['audit']['event_type'] == 'candidate.review.verified_threat'
    assert len(kb.verified) == 1
    reloaded = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    assert reloaded.candidates['window:w-v-ok'].status == VerificationState.VERIFIED_THREAT
    assert len(reloaded.verified) == 1
    assert threat_service.get_audit_log().to_list()[0]['candidate_id'] == 'window:w-v-ok'


def test_shared_kb_reset_seam_still_works(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    threat_service._reset_kb_for_tests(kb)
    assert threat_service.get_kb() is kb

    kb2 = ThreatKnowledgeBase(path=tmp_path / 'tkb2.json')
    threat_service._reset_kb_for_tests(kb2)
    assert threat_service.get_kb() is kb2
    assert threat_service.get_kb() is not kb

    # reset clears injected instance; next get_kb() should lazily create a new one.
    threat_service._reset_kb_for_tests(None)
    # Avoid touching real default path: inject a temp KB as the lazily created result.
    created = ThreatKnowledgeBase(path=tmp_path / 'tkb3.json')
    original_lock = threat_service._KB_LOCK
    try:
        # simulate lazy init by setting through seam after reset contract
        threat_service._reset_kb_for_tests(created)
        assert threat_service.get_kb() is created
    finally:
        threat_service._reset_kb_for_tests(ThreatKnowledgeBase(path=tmp_path / 'tkb-clean.json'))


def test_review_audit_history_persists_and_restores_after_restart(tmp_path):
    default_path = tmp_path / "threat_knowledge_base.json"
    # Rebind the shared KB to the conftest-isolated default path for reload check.
    kb = ThreatKnowledgeBase(path=default_path)
    threat_service._reset_kb_for_tests(kb)
    cand = ThreatCandidate.new("monitoring_window", evidence={"window_id": "w-audit"})
    cand.candidate_id = "window:w-audit"
    cand.monitoring_window = "w-audit"
    kb.add_candidate(cand)
    kb.save()

    threat_service.review_candidate("window:w-audit", "UNDER_REVIEW", "first check", actor="alice")
    threat_service.review_candidate("window:w-audit", "VERIFIED_THREAT", "confirmed", actor="bob")
    # Another TKB save must keep the persisted review audit history.
    record_window_candidate(
        _payload(window_id="w-other"),
        _result(detection_status="KNOWN ATTACK", classification="MALICIOUS", risk_category="HIGH", decision="BLOCK", refined_risk_score=91.0),
    )

    persisted = ThreatKnowledgeBase(path=default_path)
    assert [rec["event_type"] for rec in persisted.review_audit] == [
        "candidate.review.under_review",
        "candidate.review.verified_threat",
    ]

    threat_service._reset_kb_for_tests(None)
    restored_kb = get_kb()
    assert restored_kb.path == default_path
    records = threat_service.get_audit_log().to_list()
    assert [(r["candidate_id"], r["event_type"], r["actor"]) for r in records] == [
        ("window:w-audit", "candidate.review.under_review", "alice"),
        ("window:w-audit", "candidate.review.verified_threat", "bob"),
    ]
    assert records[1]["previous_status"] == "UNDER_REVIEW"
    assert records[1]["new_status"] == "VERIFIED_THREAT"


def test_tkb_without_review_audit_loads_backward_compatible(tmp_path):
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps({"version": "1.0", "verified": [], "candidates": {}}), encoding="utf-8")
    kb = ThreatKnowledgeBase(path=path)
    assert kb.review_audit == []


def test_tkb_save_is_atomic_and_preserves_previous_file_on_failure(tmp_path, monkeypatch):
    kb, _ = _seed_candidate(tmp_path, candidate_id="window:w-atomic")
    target = tmp_path / "tkb.json"
    previous = target.read_bytes()
    kb.review_audit.append(
        {
            "timestamp": 1700000000.0,
            "event_type": "candidate.review.under_review",
            "candidate_id": "window:w-atomic",
            "actor": "tester",
            "reason": "atomic check",
            "previous_status": "ANOMALY",
            "new_status": "UNDER_REVIEW",
        }
    )
    import ml.threat_intelligence.knowledge_base as kb_module

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(kb_module.os, "replace", boom)
    try:
        kb.save()
        assert False, "expected atomic replace failure"
    except OSError as exc:
        assert "disk full" in str(exc)

    assert target.read_bytes() == previous
    leftovers = [
        p.name
        for p in target.parent.iterdir()
        if p.name.startswith(f".{target.name}.") and p.name.endswith(".tmp")
    ]
    assert leftovers == []


def test_review_candidate_atomic_save_failure_rolls_back_status_and_audit(tmp_path, monkeypatch):
    kb, cand = _seed_candidate(tmp_path, candidate_id="window:w-atomic-review")
    target = tmp_path / "tkb.json"
    previous = target.read_bytes()
    original_status = cand.status
    import ml.threat_intelligence.knowledge_base as kb_module

    def boom(_src, _dst):
        raise OSError("disk full")

    monkeypatch.setattr(kb_module.os, "replace", boom)
    try:
        threat_service.review_candidate("window:w-atomic-review", "UNDER_REVIEW", "checking")
        assert False, "expected atomic replace failure"
    except OSError:
        pass

    assert cand.status == original_status
    assert kb.candidates["window:w-atomic-review"].status == original_status
    assert kb.review_audit == []
    assert threat_service.get_audit_log().to_list() == []
    assert target.read_bytes() == previous


def test_review_audit_loader_skips_malformed_timestamp_records(tmp_path):
    path = tmp_path / "malformed_audit.json"
    path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "verified": [],
                "candidates": {},
                "review_audit": [
                    "not-a-dict",
                    {"event_type": "bad.missing_ts", "candidate_id": "window:w-1"},
                    {
                        "timestamp": 1700000000.0,
                        "event_type": "candidate.review.under_review",
                        "candidate_id": "window:w-2",
                        "actor": "tester",
                        "reason": "valid entry",
                        "previous_status": "ANOMALY",
                        "new_status": "UNDER_REVIEW",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    kb = ThreatKnowledgeBase(path=path)
    threat_service._reset_kb_for_tests(kb)
    records = threat_service.get_audit_log().to_list()
    assert len(records) == 1
    assert records[0]["candidate_id"] == "window:w-2"
    assert records[0]["event_type"] == "candidate.review.under_review"
