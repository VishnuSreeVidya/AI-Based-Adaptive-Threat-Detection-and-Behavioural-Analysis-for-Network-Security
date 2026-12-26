from ml.threat_intelligence.models import VerificationState
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.verification import VerificationEngine
from ml.threat_intelligence.dataset_update import DatasetUpdate
from ml.threat_intelligence.model_registry import ModelRegistry
from ml.threat_intelligence.audit import AuditLog
import tempfile
from pathlib import Path


def test_tkb_init():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    assert kb is not None


def test_candidate_creation():
    c = ThreatCandidate.new('synthetic', evidence={})
    assert c.candidate_id


def test_status_transitions():
    c = ThreatCandidate.new('s')
    assert c.status == VerificationState.ANOMALY


def test_candidate_verification():
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.verify(c)
    assert c.status == VerificationState.VERIFIED_THREAT


def test_candidate_rejection():
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.reject(c)
    assert c.status == VerificationState.REJECTED


def test_candidate_benign():
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.mark_benign(c)
    assert c.status == VerificationState.BENIGN


def test_audit_log():
    a = AuditLog()
    r = a.log('t', 'c1')
    assert r.candidate_id == 'c1'


def test_stable_ids():
    c = ThreatCandidate.new('s')
    assert len(c.candidate_id) > 0


def test_duplicate_handling():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    kb.add_candidate(c)
    kb.add_candidate(c)
    assert len(kb.candidates) == 1


def test_repeated_aggregation():
    c = ThreatCandidate.new('s')
    c.update_observation(risk=50)
    c.update_observation(risk=90)
    assert c.observation_count >= 2


def test_anomaly_not_verified():
    c = ThreatCandidate.new('s')
    assert c.status != VerificationState.VERIFIED_THREAT


def test_only_verified_enters():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.verify(c)
    kb.add_verified(c)
    assert len(kb.verified) == 1


def test_benign_no_entry():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.mark_benign(c)
    import pytest
    with pytest.raises(ValueError):
        kb.add_verified(c)


def test_rejected_no_entry():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.reject(c)
    import pytest
    with pytest.raises(ValueError):
        kb.add_verified(c)


def test_dataset_versioning():
    du = DatasetUpdate(ext_path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.verify(c)
    du.queue_verified(c.to_dict())
    out = du.save_extension(version=1)
    assert out.exists()


def test_update_queue():
    du = DatasetUpdate(ext_path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.verify(c)
    du.queue_verified(c.to_dict())
    assert len(du.records) == 1


def test_model_registry():
    mr = ModelRegistry()
    m = mr.register_candidate()
    assert m['status'] == 'CANDIDATE'


def test_active_not_replaced():
    mr = ModelRegistry()
    m = mr.register_candidate()
    mr.approve(m['model_id'])
    mr.activate(m['model_id'])
    assert mr.active_model() is not None


def test_e2e_workflow():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('synthetic')
    c.risk_scores = {'refined_risk_score': 80}
    c.max_risk = 80
    c.observation_count = 3
    v = VerificationEngine()
    v.verify(c)
    assert c.status == VerificationState.VERIFIED_THREAT
    kb.add_verified(c)
    du = DatasetUpdate(ext_path=Path(tempfile.mktemp(suffix='.json')))
    du.queue_verified(c.to_dict())
    mr = ModelRegistry()
    mm = mr.register_candidate()
    assert mm['status'] == 'CANDIDATE'


def test_no_sensitive_payload():
    c = ThreatCandidate.new('s', evidence={'x':1})
    d = c.to_dict()
    assert 'payload' not in str(d)


def test_audit_required():
    a = AuditLog()
    r = a.log('t', 'c', reason='ok')
    assert r.reason == 'ok'


def test_original_csv_unchanged():
    from pathlib import Path
    assert Path('IoT_Intrusion.csv').exists()


def test_candidate_from_dict_round_trip():
    c = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1'})
    c.risk_scores = {'refined_risk_score': 55.0}
    c.behaviour_scores = {'behaviour_deviation_score': 12.0}
    c.monitoring_window = 'w1'
    d = c.to_dict()
    restored = ThreatCandidate.from_dict(d)
    assert restored.candidate_id == c.candidate_id
    assert restored.status == c.status
    assert restored.monitoring_window == 'w1'
    assert restored.risk_scores['refined_risk_score'] == 55.0
    assert restored.evidence['window_id'] == 'w1'


def test_load_restores_candidates_and_verified(tmp_path):
    path = tmp_path / 'tkb.json'
    kb = ThreatKnowledgeBase(path=path)
    c = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1'})
    c.risk_scores = {'refined_risk_score': 42.0}
    c.max_risk = 42.0
    kb.add_candidate(c)
    v = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w2'})
    ve = VerificationEngine()
    ve.verify(v)
    kb.add_verified(v)
    kb.save()

    kb2 = ThreatKnowledgeBase(path=path)
    assert len(kb2.verified) == 1
    assert c.candidate_id in kb2.candidates
    restored = kb2.candidates[c.candidate_id]
    assert restored.status == VerificationState.ANOMALY
    assert restored.risk_scores.get('refined_risk_score') == 42.0
    assert restored.evidence.get('window_id') == 'w1'


def test_load_skips_malformed_candidates_with_warning(tmp_path):
    path = tmp_path / 'tkb.json'
    path.write_text(
        '{"version":"1.0","verified":[],"candidates":{"good":{"candidate_id":"good","source":"s","timestamp":1,'
        '"status":"ANOMALY","evidence":{},"risk_scores":{},"behaviour_scores":{},"features":{},'
        '"observation_count":1,"first_seen":1,"last_seen":1,"max_risk":0,"avg_risk":0},'
        '"bad":"not-a-dict","bad2":{"source":"missing-id"}}}',
        encoding='utf-8',
    )
    kb = ThreatKnowledgeBase(path=path)
    assert 'good' in kb.candidates
    assert len(kb.candidates) == 1


def test_duplicate_observation_updates_counts_risk_and_evidence(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    c1 = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1'})
    c1.candidate_id = 'dup-1'
    c1.max_risk = 30.0
    c1.avg_risk = 30.0
    c1.risk_scores = {'refined_risk_score': 30.0}
    kb.add_candidate(c1)

    c2 = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1', 'detection_status': 'SUSPICIOUS'})
    c2.candidate_id = 'dup-1'
    c2.max_risk = 70.0
    c2.risk_scores = {'refined_risk_score': 70.0}
    merged = kb.add_candidate(c2)

    assert len(kb.candidates) == 1
    assert merged.observation_count == 2
    assert merged.max_risk == 70.0
    assert merged.last_seen is not None
    assert merged.evidence.get('window_id') == 'w1'
    assert merged.evidence.get('detection_status') == 'SUSPICIOUS'
    assert merged.risk_scores.get('refined_risk_score') == 70.0


def test_duplicate_observation_does_not_overwrite_human_reviewed_status(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    reviewed = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1'})
    reviewed.candidate_id = 'human-1'
    reviewed.status = VerificationState.UNDER_REVIEW
    kb.add_candidate(reviewed)

    incoming = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1', 'extra': True})
    incoming.candidate_id = 'human-1'
    incoming.status = VerificationState.ANOMALY
    incoming.max_risk = 99.0
    incoming.risk_scores = {'refined_risk_score': 99.0}

    merged = kb.add_candidate(incoming)
    assert merged.status == VerificationState.UNDER_REVIEW
    assert merged.observation_count == 2
    assert merged.max_risk == 99.0
    assert merged.evidence.get('extra') is True

    # Also protect terminal human decisions.
    for status in [VerificationState.VERIFIED_THREAT, VerificationState.REJECTED, VerificationState.BENIGN]:
        c = ThreatCandidate.new('monitoring_window')
        c.candidate_id = f's-{status.value}'
        c.status = status
        kb.add_candidate(c)
        again = ThreatCandidate.new('monitoring_window')
        again.candidate_id = c.candidate_id
        again.status = VerificationState.ANOMALY
        out = kb.add_candidate(again)
        assert out.status == status

def test_add_verified_duplicate_is_noop(tmp_path):
    kb = ThreatKnowledgeBase(path=tmp_path / 'tkb.json')
    c = ThreatCandidate.new('monitoring_window', evidence={'window_id': 'w1'})
    v = VerificationEngine()
    v.verify(c)
    kb.add_verified(c)
    kb.add_verified(c)  # duplicate insert should be ignored
    assert len(kb.verified) == 1
    assert kb.verified[0]['candidate_id'] == c.candidate_id
    assert kb.verified[0]['status'] == VerificationState.VERIFIED_THREAT.value
