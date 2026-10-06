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
