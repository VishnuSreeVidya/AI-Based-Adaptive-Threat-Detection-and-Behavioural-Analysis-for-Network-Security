"""Stage 4: controlled sandbox verification linked to windows / TKB candidates.

This service reuses the existing safe controlled fixtures (``sandbox/fixtures``)
and the existing behaviour analysis service (``behaviour_service``). It never
accepts uploaded files, executables, custom scripts, shell commands, network
operations or real malware. Only the approved named scenarios are allowed.

Evidence is compact and clearly labelled ``controlled_sandbox_simulation``.
It is supporting evidence only: not malware execution and not proof of an
attack. Human review of TKB candidates remains mandatory; this service never
creates, verifies, rejects or promotes a candidate.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from backend.app.services import behaviour_service, monitoring_service, threat_service
from monitoring.errors import MonitoringError
from sandbox.fixtures import SCENARIOS

__all__ = ["SandboxVerificationError", "verify", "DISCLAIMER", "EVIDENCE_TYPE"]

EVIDENCE_TYPE = "controlled_sandbox_simulation"
DISCLAIMER = (
    "Controlled sandbox simulation only. This is not malware execution and is "
    "not proof of an attack. Human review of TKB candidates remains mandatory."
)


class SandboxVerificationError(ValueError):
    """Client-visible validation error for sandbox verification."""


def _f(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):
        return default
    return out


def _feature_summary(deviations: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = deviations.get("feature_deviations")
    if not isinstance(raw, dict):
        return []
    rows: List[Dict[str, Any]] = []
    for name, dev in raw.items():
        if not isinstance(dev, dict):
            continue
        rows.append(
            {
                "feature": str(name),
                "current_value": _f(dev.get("current_value")),
                "baseline_mean": _f(dev.get("baseline_mean")),
                "absolute_difference": _f(dev.get("absolute_difference")),
                "normalized_deviation": _f(dev.get("normalized_deviation")),
            }
        )
    rows.sort(key=lambda row: row["normalized_deviation"], reverse=True)
    return rows


def _top_contributors(deviations: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw = deviations.get("top_contributors")
    if not isinstance(raw, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in raw[:5]:
        if not isinstance(item, dict):
            continue
        feature = str(item.get("feature") or "").strip()
        if not feature:
            continue
        out.append(
            {
                "feature": feature,
                "contribution": _f(item.get("contribution")),
            }
        )
    return out


def verify(
    window_id: Any = None,
    candidate_id: Any = None,
    scenario: str = "NORMAL_BEHAVIOUR",
) -> Dict[str, Any]:
    """Run one approved controlled scenario and attach compact evidence.

    ``window_id`` or ``candidate_id`` (or both) must be supplied. An existing
    TKB candidate is attached only when it already exists; no candidate is
    created or reviewed here. A monitoring window is updated only when it is
    still present in the in-memory monitoring results.
    """
    wid = str(window_id or "").strip()
    cid = str(candidate_id or "").strip()
    name = str(scenario or "").strip()
    if name not in SCENARIOS:
        raise SandboxVerificationError(
            f"unapproved sandbox scenario: {scenario!r}; allowed: {', '.join(SCENARIOS)}"
        )
    if not wid and not cid:
        raise SandboxVerificationError("window_id or candidate_id is required")

    explicit_wid = bool(wid)
    candidate = None
    window: Optional[Dict[str, Any]] = None

    if cid:
        candidate = threat_service.get_kb().get_candidate(cid)
        if candidate is None:
            raise LookupError(f"candidate not found: {cid}")
        if not wid:
            wid = str(
                candidate.monitoring_window
                or candidate.evidence.get("window_id")
                or ""
            ).strip()
    else:
        # Window-only verification: link the deterministic window candidate
        # only if it already exists. Never create one.
        linked_candidate_id = f"window:{wid}"
        if threat_service.get_kb().get_candidate(linked_candidate_id) is not None:
            cid = linked_candidate_id

    if wid:
        try:
            found = monitoring_service._find_window(wid)
        except MonitoringError as exc:
            if explicit_wid:
                raise LookupError(str(exc)) from exc
            found = None
        if found is not None:
            window = found
            window_id = str(found.get("window_id"))

    result = behaviour_service.analyze({"scenario": name, "features": {}})
    deviations = result.get("deviations") or {}
    evidence: Dict[str, Any] = {
        "window_id": str(window_id or wid) or None,
        "candidate_id": cid or None,
        "scenario": name,
        "behaviour_deviation_score": _f(result.get("behaviour_deviation_score")),
        "category": str(result.get("category") or "UNKNOWN"),
        "top_contributors": _top_contributors(deviations),
        "feature_deviations": _feature_summary(deviations),
        "timestamp": time.time(),
        "evidence_type": EVIDENCE_TYPE,
        "disclaimer": DISCLAIMER,
    }

    updated_candidate = None
    if cid:
        attached = threat_service.attach_sandbox_evidence(cid, evidence)
        updated_candidate = attached.get("candidate")
    if window is not None:
        window["sandbox_verification"] = dict(evidence)
        # Persist the window-attached sandbox evidence; best-effort so a
        # snapshot failure never changes the verification outcome.
        monitoring_service.persist_runtime_state()

    return {
        "window_id": evidence["window_id"],
        "candidate_id": evidence["candidate_id"],
        "scenario": name,
        "evidence": evidence,
        "candidate": updated_candidate,
    }
