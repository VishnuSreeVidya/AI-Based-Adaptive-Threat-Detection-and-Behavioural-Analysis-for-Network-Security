
from ml.threat_intelligence.models import VerificationState
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.verification import VerificationEngine
from ml.threat_intelligence.dataset_update import DatasetUpdate
from ml.threat_intelligence.model_registry import ModelRegistry
from ml.threat_intelligence.audit import AuditLog
from pathlib import Path
import tempfile
import pytest

def test_tkb_init():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    assert kb is not None

def test_candidate_creation():
    c = ThreatCandidate.new('synthetic', evidence={})
    assert c.candidate_id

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

def test_duplicate_handling():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    kb.add_candidate(c)
    kb.add_candidate(c)
    assert len(kb.candidates) == 1

def test_only_verified_enters():
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix='.json')))
    c = ThreatCandidate.new('s')
    v = VerificationEngine()
    v.verify(c)
    kb.add_verified(c)
    assert len(kb.verified) == 1
