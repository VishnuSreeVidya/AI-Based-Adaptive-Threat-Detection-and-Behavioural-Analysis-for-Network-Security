from __future__ import annotations

from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase


def list_threats() -> dict:
    kb = ThreatKnowledgeBase()
    return {
        "candidates": [c.to_dict() for c in kb.candidates.values()],
        "verified": list(kb.verified),
    }
