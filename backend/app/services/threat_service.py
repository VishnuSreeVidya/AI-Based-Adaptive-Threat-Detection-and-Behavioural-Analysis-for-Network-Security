from __future__ import annotations
from pathlib import Path
import tempfile
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase


def list_threats() -> dict:
    kb = ThreatKnowledgeBase(path=Path(tempfile.mktemp(suffix=".json")))
    return {"candidates": [], "verified": kb.verified}
