"""Priority 1 focused tests: Threat Knowledge Base test isolation.

These tests prove that default TKB instances and threat_service operations
write only to the per-test temporary TKB file. The production TKB JSON file is
read for a fingerprint check only and must never change.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from backend.app.services import threat_service
from ml.threat_intelligence import knowledge_base as tkb_module
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase

PRODUCTION_TKB_PATH = Path("data/processed/threat_knowledge_base.json")


def _production_fingerprint() -> str | None:
    """Return a read-only fingerprint of the production TKB file."""
    if not PRODUCTION_TKB_PATH.exists():
        return None
    return hashlib.sha256(PRODUCTION_TKB_PATH.read_bytes()).hexdigest()


def test_default_tkb_path_is_redirected_to_tmp_path(tmp_path):
    before = _production_fingerprint()

    kb = ThreatKnowledgeBase()
    service_kb = threat_service.get_kb()

    assert tkb_module.DEFAULT_TKB_PATH != PRODUCTION_TKB_PATH
    assert tkb_module.DEFAULT_TKB_PATH.parent == tmp_path
    assert kb.path == tkb_module.DEFAULT_TKB_PATH
    assert service_kb.path == tkb_module.DEFAULT_TKB_PATH
    assert service_kb.path != PRODUCTION_TKB_PATH
    assert _production_fingerprint() == before


def test_threat_service_operations_write_only_to_isolated_path(tmp_path):
    before = _production_fingerprint()

    recorded = threat_service.record_window_candidate(
        {
            "window_id": "w-isolation",
            "timestamp": 1700000000.0,
            "activity_id": "ACT-ISOLATION",
        },
        {
            "window_id": "w-isolation",
            "timestamp": 1700000000.0,
            "detection_status": "KNOWN ATTACK",
            "classification": "MALICIOUS",
            "risk_category": "HIGH",
            "decision": "BLOCK",
            "refined_risk_score": 91.0,
        },
    )
    assert recorded is not None
    assert recorded["candidate_id"] == "window:w-isolation"

    reviewed = threat_service.review_candidate(
        "window:w-isolation",
        "UNDER_REVIEW",
        "test isolation check",
        actor="pytest",
    )
    assert reviewed["candidate"]["status"] == "UNDER_REVIEW"

    attached = threat_service.attach_sandbox_evidence(
        "window:w-isolation",
        {
            "window_id": "w-isolation",
            "candidate_id": "window:w-isolation",
            "scenario": "NORMAL_BEHAVIOUR",
            "behaviour_deviation_score": 18.64,
            "category": "LOW",
            "top_contributors": [],
            "feature_deviations": [],
            "timestamp": 1700000001.0,
            "evidence_type": "controlled_sandbox_simulation",
            "disclaimer": "Controlled sandbox simulation only.",
        },
    )
    assert attached["candidate"]["candidate_id"] == "window:w-isolation"

    kb = threat_service.get_kb()
    assert kb.path == tmp_path / "threat_knowledge_base.json"
    assert kb.path != PRODUCTION_TKB_PATH
    assert kb.path.exists()
    assert ThreatKnowledgeBase(path=kb.path).candidates["window:w-isolation"].status.value == (
        "UNDER_REVIEW"
    )
    assert _production_fingerprint() == before


def test_multiple_default_kb_instances_use_the_isolated_path(tmp_path):
    before = _production_fingerprint()

    kb_one = ThreatKnowledgeBase()
    candidate = ThreatCandidate.new(
        "monitoring_window", evidence={"window_id": "w-multi-instance"}
    )
    kb_one.add_candidate(candidate)
    kb_one.save()

    kb_two = ThreatKnowledgeBase()

    assert kb_one.path == kb_two.path == tkb_module.DEFAULT_TKB_PATH
    assert kb_one.path == tmp_path / "threat_knowledge_base.json"
    assert kb_one.path != PRODUCTION_TKB_PATH
    assert candidate.candidate_id in kb_two.candidates
    assert _production_fingerprint() == before
