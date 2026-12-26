from __future__ import annotations

import copy
import logging
import threading
from typing import Any, Dict, Optional

from ml.threat_intelligence.audit import AuditLog
from ml.threat_intelligence.candidate import ThreatCandidate
from ml.threat_intelligence.knowledge_base import ThreatKnowledgeBase
from ml.threat_intelligence.models import VerificationState
from ml.threat_intelligence.verification import VerificationEngine

logger = logging.getLogger(__name__)

__all__ = [
    "get_kb",
    "list_threats",
    "is_candidate_eligible",
    "build_window_candidate",
    "record_window_candidate",
    "attach_sandbox_evidence",
    "review_candidate",
    "get_audit_log",
]

_KB_LOCK = threading.Lock()
_kb: ThreatKnowledgeBase | None = None
_audit_log = AuditLog()
_verifier = VerificationEngine()

SUPPORTED_REVIEW_ACTIONS = {
    "UNDER_REVIEW": VerificationState.UNDER_REVIEW,
    "VERIFIED_THREAT": VerificationState.VERIFIED_THREAT,
    "REJECTED": VerificationState.REJECTED,
    "BENIGN": VerificationState.BENIGN,
}

# Detection statuses that indicate an eligible threat-candidate observation.
_ELIGIBLE_DETECTION_STATUSES = {"SUSPICIOUS", "KNOWN ATTACK", "ANOMALOUS"}
_ELIGIBLE_RISK_CATEGORIES = {"MEDIUM", "HIGH"}
# Decisions that imply the pipeline asked for verification/restriction.
_ELIGIBLE_DECISION_TOKENS = ("VERIFY", "RESTRICT", "BLOCK")


def _audit_log_from_kb(kb: ThreatKnowledgeBase | None) -> AuditLog:
    log = AuditLog()
    if kb is not None:
        log.load_records(getattr(kb, "review_audit", []))
    return log


def get_audit_log() -> AuditLog:
    if _kb is None:
        get_kb()
    return _audit_log


def _reset_kb_for_tests(kb: ThreatKnowledgeBase | None = None) -> None:
    """Test seam (non-production): inject or clear the shared KB instance."""
    global _kb, _audit_log, _verifier
    with _KB_LOCK:
        _kb = kb
        _audit_log = _audit_log_from_kb(kb)
        _verifier = VerificationEngine()


def get_kb() -> ThreatKnowledgeBase:
    """Return the shared ThreatKnowledgeBase instance (lazy, thread-safe)."""
    global _kb, _audit_log
    if _kb is not None:
        return _kb
    with _KB_LOCK:
        if _kb is None:
            _kb = ThreatKnowledgeBase()
            _audit_log = _audit_log_from_kb(_kb)
        return _kb


def list_threats() -> dict:
    kb = get_kb()
    # Read under the KB lock pattern used by callers; the KB itself is a simple
    # in-memory store. Copy values for a stable response.
    with _KB_LOCK:
        return {
            "candidates": [c.to_dict() for c in kb.candidates.values()],
            "verified": list(kb.verified),
        }


def _as_str(value: Any) -> str:
    return str(value or "").strip()


def _upper(value: Any) -> str:
    return _as_str(value).upper()


def _safe_float(value: Any) -> Optional[float]:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    if out != out or out in (float("inf"), float("-inf")):
        return None
    return out


def _safe_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_str_list(value: Any, *, limit: int = 10, max_len: int = 160) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for item in value[:limit]:
        text = _as_str(item)
        if not text:
            continue
        out.append(text[:max_len])
    return out


def _feature_availability_summary(value: Any) -> Dict[str, Any]:
    """Keep only scalar availability/count metadata (no raw feature vectors)."""
    if not isinstance(value, dict):
        return {}
    summary: Dict[str, Any] = {}
    for key in (
        "total_contract_features",
        "provided_feature_count",
        "missing_feature_count",
        "defaulted_feature_count",
        "coverage_ratio",
        "has_model_features",
    ):
        if key not in value:
            continue
        v = value.get(key)
        if isinstance(v, bool):
            summary[key] = v
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            fv = _safe_float(v)
            if fv is not None:
                summary[key] = fv
        elif isinstance(v, str):
            summary[key] = v[:80]
    return summary


def _anomaly_explanation_summary(value: Any) -> Dict[str, Any]:
    """Keep a compact, safe GCAE attribution summary (no raw feature vectors)."""
    if not isinstance(value, dict):
        return {}
    out: Dict[str, Any] = {
        "feature_space": "model_scaled",
        "disclaimer": (
            "Anomaly is not proof of attack; feature contributions explain "
            "reconstruction error only."
        ),
    }
    total = _safe_float(value.get("total_squared_error"))
    if total is not None:
        out["total_squared_error"] = total
    contributors: list[Dict[str, Any]] = []
    items = value.get("top_contributors")
    if isinstance(items, list):
        for item in items[:5]:
            if not isinstance(item, dict):
                continue
            feature = _as_str(item.get("feature"))
            if not feature:
                continue
            entry: Dict[str, Any] = {"feature": feature[:120]}
            for key in (
                "input_value",
                "reconstructed_value",
                "squared_error",
                "contribution",
            ):
                fv = _safe_float(item.get(key))
                if fv is not None:
                    entry[key] = fv
            contributors.append(entry)
    if contributors:
        out["top_contributors"] = contributors
    disclaimer = _as_str(value.get("disclaimer"))
    if disclaimer:
        out["disclaimer"] = disclaimer[:240]
    return out


def is_candidate_eligible(result: Dict[str, Any] | None, payload: Dict[str, Any] | None = None) -> bool:
    """Return True when an analysis result should become/update a TKB candidate.

    Eligibility (any match): suspicious/known-attack/anomalous detection status;
    malicious classification; MEDIUM/HIGH risk category; or a decision that
    indicates verification/restriction/blocking. Normal benign/LOW results are
    not eligible unless another condition matches.
    """
    data = result if isinstance(result, dict) else {}

    detection_status = _upper(data.get("detection_status"))
    classification = _upper(data.get("classification"))
    risk_category = _upper(data.get("risk_category"))
    decision = _upper(data.get("decision"))

    # A bare SUSPICIOUS status is not enough for a TKB candidate: a NORMAL
    # window can carry behaviour category MEDIUM while refined risk stays LOW
    # and the decision stays ALLOW. Candidate creation requires stronger
    # evidence: a known-attack/anomaly status, malicious classification,
    # MEDIUM/HIGH risk, or a VERIFY/RESTRICT/BLOCK decision.
    if detection_status in {"KNOWN ATTACK", "ANOMALOUS"}:
        return True
    if classification == "MALICIOUS":
        return True
    if risk_category in _ELIGIBLE_RISK_CATEGORIES:
        return True
    if any(token in decision for token in _ELIGIBLE_DECISION_TOKENS):
        return True
    return False


def _candidate_id_for_window(window_id: str) -> str:
    return f"window:{window_id}"


def build_window_candidate(payload: Dict[str, Any], result: Dict[str, Any]) -> ThreatCandidate | None:
    """Build a safe ThreatCandidate from a monitoring window payload/result.

    Returns None when required identity is missing. Stores only safe scalar
    summaries and concise reasons (no raw telemetry/events/feature vectors).
    """
    payload_data = payload if isinstance(payload, dict) else {}
    result_data = result if isinstance(result, dict) else {}

    window_id = _as_str(payload_data.get("window_id") or result_data.get("window_id"))
    if not window_id:
        return None

    candidate_id = _candidate_id_for_window(window_id)
    timestamp = _safe_float(payload_data.get("timestamp"))
    if timestamp is None:
        timestamp = _safe_float(result_data.get("timestamp"))
    if timestamp is None:
        # ThreatCandidate.new() would generate time.time(); keep deterministic-ish
        # fallback by using 0.0 only when no timestamp exists.
        import time as _time

        timestamp = _time.time()

    evidence: Dict[str, Any] = {
        "window_id": window_id,
        "candidate_origin": "monitoring_window",
    }
    activity_id = _as_str(payload_data.get("activity_id") or result_data.get("activity_id"))
    if activity_id:
        evidence["activity_id"] = activity_id
    source_scenario = _as_str(
        payload_data.get("source_scenario") or result_data.get("source_scenario")
    )
    if source_scenario:
        evidence["source_scenario"] = source_scenario
    monitoring_state = _as_str(result_data.get("monitoring_state"))
    if monitoring_state:
        evidence["monitoring_state"] = monitoring_state

    detection_status = _as_str(result_data.get("detection_status"))
    if detection_status:
        evidence["detection_status"] = detection_status
    classification = _as_str(result_data.get("classification"))
    if classification:
        evidence["classification"] = classification
    decision = _as_str(result_data.get("decision"))
    if decision:
        evidence["decision"] = decision
    risk_category = _as_str(result_data.get("risk_category"))
    if risk_category:
        evidence["risk_category"] = risk_category

    # Concise reasons only (no verbose traces / raw payloads).
    reasons = _safe_str_list(result_data.get("reasons"), limit=8, max_len=200)
    if reasons:
        evidence["reasons"] = reasons

    availability = _feature_availability_summary(result_data.get("feature_availability"))
    if availability:
        evidence["feature_availability"] = availability
    missing_feature_count = _safe_int(result_data.get("missing_feature_count"))
    if missing_feature_count is not None:
        evidence["missing_feature_count"] = missing_feature_count

    anomaly_explanation = _anomaly_explanation_summary(
        result_data.get("anomaly_explanation")
    )
    if anomaly_explanation:
        evidence["anomaly_explanation"] = anomaly_explanation

    risk_scores: Dict[str, Any] = {}
    for key in (
        "malicious_probability",
        "anomaly_score",
        "initial_risk_score",
        "refined_risk_score",
    ):
        val = _safe_float(result_data.get(key))
        if val is not None:
            risk_scores[key] = val

    behaviour_scores: Dict[str, Any] = {}
    for key in ("behaviour_deviation_score", "behavioural_adjustment"):
        val = _safe_float(result_data.get(key))
        if val is not None:
            behaviour_scores[key] = val
    behaviour_category = _as_str(result_data.get("behaviour_category"))
    if behaviour_category:
        behaviour_scores["behaviour_category"] = behaviour_category

    # Top contributors are compact name/magnitude summaries; keep only safe fields.
    top = result_data.get("behaviour_top_contributors")
    if not isinstance(top, list):
        top = result_data.get("top_contributors")
    if isinstance(top, list):
        compact_top: list[Dict[str, Any]] = []
        for item in top[:5]:
            if not isinstance(item, dict):
                continue
            name = _as_str(item.get("feature") or item.get("name"))
            if not name:
                continue
            entry: Dict[str, Any] = {"feature": name}
            for k in ("deviation", "contribution", "severity"):
                fv = _safe_float(item.get(k))
                if fv is not None:
                    entry[k] = fv
            compact_top.append(entry)
        if compact_top:
            behaviour_scores["top_contributors"] = compact_top

    cand = ThreatCandidate(
        candidate_id=candidate_id,
        source="monitoring_window",
        timestamp=timestamp,
        evidence=evidence,
        risk_scores=risk_scores,
        behaviour_scores=behaviour_scores,
        features={},  # never store raw feature vectors
        monitoring_window=window_id,
        status=VerificationState.ANOMALY,
    )
    refined = risk_scores.get("refined_risk_score")
    if isinstance(refined, (int, float)):
        cand.max_risk = float(refined)
        cand.avg_risk = float(refined)
    return cand


def record_window_candidate(payload: Dict[str, Any], result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Create/update a TKB candidate for an eligible monitoring window result.

    Best-effort: persistence/serialization failures are logged and never raised.
    Returns the candidate dict when recorded/updated, else None.
    """
    try:
        if not is_candidate_eligible(result, payload):
            return None
        candidate = build_window_candidate(payload, result)
        if candidate is None:
            return None

        kb = get_kb()
        with _KB_LOCK:
            stored = kb.add_candidate(candidate)
            kb.save()
            return stored.to_dict()
    except Exception:
        window_id = ""
        if isinstance(payload, dict):
            window_id = _as_str(payload.get("window_id"))
        if not window_id and isinstance(result, dict):
            window_id = _as_str(result.get("window_id"))
        logger.warning(
            "threat candidate persistence failed for window %s",
            window_id or "<unknown>",
            exc_info=True,
        )
        return None


def _summary_sandbox_evidence(value: Any) -> Dict[str, Any]:
    """Validate and keep only safe, compact sandbox simulation evidence."""
    if not isinstance(value, dict):
        raise ValueError("sandbox evidence must be a dict")
    if _as_str(value.get("evidence_type")) != "controlled_sandbox_simulation":
        raise ValueError("invalid sandbox evidence_type")
    scenario = _as_str(value.get("scenario"))
    if not scenario:
        raise ValueError("sandbox evidence scenario is required")
    disclaimer = _as_str(value.get("disclaimer"))
    if not disclaimer:
        raise ValueError("sandbox evidence disclaimer is required")
    score = _safe_float(value.get("behaviour_deviation_score"))
    if score is None:
        raise ValueError("sandbox evidence behaviour_deviation_score is required")
    timestamp = _safe_float(value.get("timestamp"))
    if timestamp is None:
        raise ValueError("sandbox evidence timestamp is required")

    out: Dict[str, Any] = {
        "window_id": _as_str(value.get("window_id")) or None,
        "candidate_id": _as_str(value.get("candidate_id")) or None,
        "scenario": scenario[:80],
        "behaviour_deviation_score": score,
        "category": _as_str(value.get("category"))[:20],
        "top_contributors": [],
        "feature_deviations": [],
        "timestamp": timestamp,
        "evidence_type": "controlled_sandbox_simulation",
        "disclaimer": disclaimer[:300],
    }

    top = value.get("top_contributors")
    if isinstance(top, list):
        items: list[Dict[str, Any]] = []
        for item in top[:5]:
            if not isinstance(item, dict):
                continue
            feature = _as_str(item.get("feature"))
            if not feature:
                continue
            entry: Dict[str, Any] = {"feature": feature[:120]}
            contribution = _safe_float(item.get("contribution"))
            if contribution is not None:
                entry["contribution"] = contribution
            items.append(entry)
        out["top_contributors"] = items

    deviations = value.get("feature_deviations")
    if isinstance(deviations, list):
        rows: list[Dict[str, Any]] = []
        for row in deviations[:12]:
            if not isinstance(row, dict):
                continue
            feature = _as_str(row.get("feature"))
            if not feature:
                continue
            entry = {"feature": feature[:120]}
            for key in (
                "current_value",
                "baseline_mean",
                "absolute_difference",
                "normalized_deviation",
            ):
                fv = _safe_float(row.get(key))
                if fv is not None:
                    entry[key] = fv
            rows.append(entry)
        out["feature_deviations"] = rows
    return out


def attach_sandbox_evidence(candidate_id: Any, evidence: Any) -> Dict[str, Any]:
    """Attach compact sandbox evidence to an existing candidate without review.

    Never creates, verifies, rejects or promotes a candidate. If persistence
    fails, the in-memory evidence is rolled back and the error is raised.
    """
    cid = _as_str(candidate_id)
    if not cid:
        raise ValueError("candidate_id is required")
    summary = _summary_sandbox_evidence(evidence)
    kb = get_kb()
    with _KB_LOCK:
        cand = kb.get_candidate(cid)
        if cand is None:
            raise LookupError(f"candidate not found: {cid}")
        previous_evidence = copy.deepcopy(cand.evidence)
        previous_status = cand.status
        cand.evidence["sandbox_verification"] = summary
        try:
            kb.save()
        except Exception:
            cand.evidence = previous_evidence
            cand.status = previous_status
            raise
        return {"candidate": cand.to_dict(), "evidence": summary}


def _normalize_review_action(action: Any) -> str:
    normalized = _upper(action)
    if normalized not in SUPPORTED_REVIEW_ACTIONS:
        allowed = ", ".join(sorted(SUPPORTED_REVIEW_ACTIONS))
        raise ValueError(f"invalid review action: {action!r}; supported actions: {allowed}")
    return normalized


def review_candidate(
    candidate_id: Any,
    action: Any,
    reason: Any,
    actor: Any = "human",
) -> Dict[str, Any]:
    """Apply an explicit human review action to an existing TKB candidate.

    Never called automatically by monitoring/detection. Persists status changes
    and reports errors accurately. On failure, in-memory state is rolled back and
    no audit entry/success result is produced.
    """
    cid = _as_str(candidate_id)
    if not cid:
        raise ValueError("candidate_id is required")
    review_action = _normalize_review_action(action)
    review_reason = _as_str(reason)
    if not review_reason:
        raise ValueError("reason is required")
    review_actor = _as_str(actor) or "human"

    kb = get_kb()
    with _KB_LOCK:
        cand = kb.get_candidate(cid)
        if cand is None:
            raise LookupError(f"candidate not found: {cid}")

        previous_status = cand.status.value
        event_type = f"candidate.review.{review_action.lower()}"

        # Snapshot mutable state so failed verification/persistence cannot leave
        # partial in-memory updates behind.
        original_candidate_state = copy.deepcopy(
            {
                "status": cand.status,
                "evidence": cand.evidence,
                "risk_scores": cand.risk_scores,
                "behaviour_scores": cand.behaviour_scores,
                "features": cand.features,
                "observation_count": cand.observation_count,
                "first_seen": cand.first_seen,
                "last_seen": cand.last_seen,
                "max_risk": cand.max_risk,
                "avg_risk": cand.avg_risk,
                "monitoring_window": cand.monitoring_window,
            }
        )
        original_verified = copy.deepcopy(kb.verified)
        original_review_audit = copy.deepcopy(getattr(kb, "review_audit", []))
        audit = None

        def _rollback() -> None:
            for key, value in original_candidate_state.items():
                setattr(cand, key, value)
            kb.verified = original_verified
            if hasattr(kb, "review_audit"):
                kb.review_audit = original_review_audit
            if audit is not None:
                _audit_log.remove(audit)

        try:
            if review_action == "VERIFIED_THREAT":
                # Use existing verification mechanism, then add to verified KB.
                _verifier.verify(cand, reason=review_reason)
                if cand.status != VerificationState.VERIFIED_THREAT:
                    raise RuntimeError("verification did not mark candidate as VERIFIED_THREAT")
                already_verified = any(
                    isinstance(rec, dict) and rec.get("candidate_id") == cid
                    for rec in kb.verified
                )
                if not already_verified:
                    kb.add_verified(cand)
            elif review_action == "REJECTED":
                _verifier.reject(cand, reason=review_reason)
            elif review_action == "BENIGN":
                _verifier.mark_benign(cand, reason=review_reason)
            elif review_action == "UNDER_REVIEW":
                cand.status = VerificationState.UNDER_REVIEW
            else:  # pragma: no cover - guarded by _normalize_review_action
                raise ValueError(f"unsupported review action: {review_action}")

            # Persist the candidate change and audit record together.
            audit = _audit_log.log(
                event_type=event_type,
                candidate_id=cid,
                actor=review_actor,
                reason=review_reason,
                previous_status=previous_status,
                new_status=cand.status.value,
            )
            if hasattr(kb, "review_audit") and isinstance(kb.review_audit, list):
                kb.review_audit.append(audit.to_dict())
            kb.save()
        except Exception:
            _rollback()
            raise

        return {
            "candidate": cand.to_dict(),
            "review": {
                "action": review_action,
                "reason": review_reason,
                "actor": review_actor,
                "previous_status": previous_status,
                "new_status": cand.status.value,
                "audit": audit.to_dict(),
            },
        }
