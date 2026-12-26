"""Activity tracking: detect suspicious behaviour AFTER an activity was allowed.

CORE IDEA 2 - this module implements the correlation layer that the existing
per-window pipeline does not provide. It never re-implements inference,
scaling, refinement or the behaviour baseline; it only groups the pipeline's
existing results by a stable *activity identity* and raises a visible alert
when a previously ALLOWED activity changes behaviour.

Workflow (all automatic - no manual scenario selection):

    observation 1 (NORMAL)  -> pipeline ALLOW  -> activity recorded (baseline)
    observation 2 (changed) -> pipeline re-analysed -> behaviour compared with
                               the activity baseline -> risk escalated -> ALERT
    later observations      -> deduplicated (one alert per continuing change)
    behaviour returns to normal -> monitoring state reset, alert history KEPT

Safety rules:
  * an anomaly is NEVER relabelled as a confirmed attack here - the alert
    carries the pipeline's ``detection_status`` and an explicit ``threat_verdict``
    that says ANOMALOUS_UNVERIFIED for anomaly-only evidence;
  * the activity baseline is only ever established from an ALLOWED observation
    and is never updated from suspicious observations;
  * no model, scaler, dataset or behaviour baseline is touched;
  * alerts are in-memory application-level records only (no OS/network action).
"""

from __future__ import annotations

import copy
import math
import threading
import time
import uuid
from collections import OrderedDict
from typing import Any, Dict, List, Optional

__all__ = [
    "observe",
    "activities",
    "activity_detail",
    "alerts",
    "alert",
    "acknowledge_alert",
    "resolve_alert",
    "reopen_alert",
    "reset",
    "runtime_snapshot",
    "restore_runtime_snapshot",
    "ACTIVITY_ALERT_TYPES",
    "RISK_RANK",
    "MIN_ESCALATION_RISK_INCREASE",
    "MAX_ACTIVITIES",
    "MAX_ALERTS",
]

# Risk rank used ONLY to decide whether a later observation is a meaningful
# escalation over the activity's allowed baseline. The categories themselves
# come from the validated Phase 8 adaptive-risk decision (30 / 70 thresholds).
RISK_RANK: Dict[str, int] = {"UNKNOWN": 0, "LOW": 0, "MEDIUM": 1, "HIGH": 2}
ESCALATION_MIN_RANK = 1  # MEDIUM or above counts as an escalation
MIN_ESCALATION_RISK_INCREASE = 10.0  # refined-score points over the baseline

ACTIVITY_ALERT_TYPES = ("BEHAVIOUR_CHANGE_AFTER_ALLOW",)

MAX_ACTIVITIES = 500
MAX_ALERTS = 500
FEATURE_CHANGE_LIMIT = 8
MAX_OBSERVATIONS_PER_ACTIVITY = 50
LIFECYCLE_LIMIT = 50

_ZERO = ("file_count", "bytes_read", "bytes_written", "device_change")

_lock = threading.RLock()
_ACTIVITIES: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_ALERTS: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()


def _f(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):
        return default
    return out


def _rank(category: Any) -> int:
    return RISK_RANK.get(str(category or "UNKNOWN").upper(), 0)


def _snapshot(analysis: Dict[str, Any], window_id: str, timestamp: float) -> Dict[str, Any]:
    """Immutable-ish copy of the pipeline evidence for one observation."""
    return {
        "window_id": str(window_id or ""),
        "timestamp": _f(timestamp),
        "classification": str(analysis.get("classification") or ""),
        "malicious_probability": _f(analysis.get("malicious_probability")),
        "anomaly_score": _f(analysis.get("anomaly_score")),
        "initial_risk_score": _f(analysis.get("initial_risk_score")),
        "refined_risk_score": _f(analysis.get("refined_risk_score")),
        "risk_category": str(analysis.get("risk_category") or "UNKNOWN").upper(),
        "detection_status": str(analysis.get("detection_status") or "UNKNOWN"),
        "behaviour_deviation_score": _f(analysis.get("behaviour_deviation_score")),
        "behaviour_category": str(analysis.get("behaviour_category") or "UNKNOWN"),
        "behaviour_features": {
            k: _f(v) for k, v in dict(analysis.get("behaviour_features") or {}).items()
        },
        "behaviour_feature_deviations": dict(
            analysis.get("behaviour_feature_deviations") or {}
        ),
        "behaviour_top_contributors": list(
            analysis.get("behaviour_top_contributors") or []
        ),
        "decision": str(analysis.get("decision") or ""),
        "reasons": list(analysis.get("reasons") or []),
        "decision_trace": dict(analysis.get("decision_trace") or {}),
    }


def _compare_to_baseline(
    baseline_features: Dict[str, Any], current_features: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Per-feature change of the current observation vs the activity baseline."""
    changes: List[Dict[str, Any]] = []
    for name, base in (baseline_features or {}).items():
        if name not in (current_features or {}):
            continue
        b = _f(base)
        c = _f(current_features.get(name))
        abs_change = c - b
        denom = abs(b) if abs(b) > 1e-9 else 1.0
        relative = abs_change / denom
        if abs(relative) < 1e-9 and abs(abs_change) < 1e-9:
            continue
        changes.append(
            {
                "feature": str(name),
                "baseline_value": b,
                "current_value": c,
                "absolute_change": abs_change,
                "relative_change": relative,
            }
        )
    changes.sort(key=lambda row: abs(row["relative_change"]), reverse=True)
    return changes[:FEATURE_CHANGE_LIMIT]


def _maybe_f(value: Any) -> Optional[float]:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(out):
        return None
    return out


def _historical_reassessment(
    record: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    fallback_alert: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build contextual reassessment ONLY from already stored observations.

    This function never mutates the activity, the alert, the current model
    risk or any ALLOW/VERIFY/BLOCK decision. It compares the current refined
    risk score with the peak score present in the stored observation history.
    Missing or short history is reported honestly instead of being filled in.
    """
    snapshots: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {}
    baseline_features: Dict[str, Any] = {}

    if isinstance(record, dict):
        raw_history = (
            history
            if history is not None
            else record.get("observations_history") or []
        )
        snapshots = [dict(s) for s in raw_history if isinstance(s, dict)]
        snapshots.sort(key=lambda s: _f(s.get("timestamp")))
        current = dict(record.get("current") or {})
        baseline_features = dict(record.get("baseline_features") or {})
    elif isinstance(fallback_alert, dict):
        # If the activity record is unavailable, use the two analysis snapshots
        # the alert already preserves. Do not infer anything beyond them.
        for key in ("original_analysis", "updated_analysis"):
            snapshot = fallback_alert.get(key)
            if isinstance(snapshot, dict) and snapshot:
                snapshots.append(dict(snapshot))
        current = dict(fallback_alert.get("updated_analysis") or {})
        if not current and snapshots:
            current = dict(snapshots[-1])
        original = fallback_alert.get("original_analysis")
        if isinstance(original, dict):
            baseline_features = dict(original.get("behaviour_features") or {})

    if not current and snapshots:
        current = dict(snapshots[-1])

    observation_count = len(snapshots)
    sufficient_history = observation_count >= 2
    current_score = _maybe_f(current.get("refined_risk_score"))
    current_category = str(current.get("risk_category") or "UNKNOWN").upper()
    current_decision = str(current.get("decision") or "")

    scored = [
        (snap, score)
        for snap in snapshots
        for score in [_maybe_f(snap.get("refined_risk_score"))]
        if score is not None
    ]
    peak_snapshot: Optional[Dict[str, Any]] = None
    peak_score: Optional[float] = None
    peak_category = "UNKNOWN"
    if scored:
        peak_snapshot, peak_score = max(scored, key=lambda item: item[1])
        peak_category = str(peak_snapshot.get("risk_category") or "UNKNOWN").upper()

    reassessed_score = current_score
    reassessed_category = current_category
    if peak_score is not None and (
        reassessed_score is None or peak_score > reassessed_score
    ):
        reassessed_score = peak_score
        reassessed_category = peak_category

    risk_trend = [
        {
            "window_id": str(snap.get("window_id") or ""),
            "timestamp": _f(snap.get("timestamp")),
            "refined_risk_score": _maybe_f(snap.get("refined_risk_score")),
            "risk_category": str(snap.get("risk_category") or "UNKNOWN").upper(),
            "decision": str(snap.get("decision") or ""),
            "detection_status": str(snap.get("detection_status") or "UNKNOWN"),
            "behaviour_deviation_score": _maybe_f(
                snap.get("behaviour_deviation_score")
            ),
        }
        for snap in snapshots
    ]

    feature_changes = _compare_to_baseline(
        baseline_features, current.get("behaviour_features") or {}
    )

    return {
        "current_refined_risk_score": current_score,
        "current_risk_category": current_category,
        "current_decision": current_decision,
        "historical_peak_risk_score": peak_score,
        "historical_peak_risk_category": peak_category,
        "historical_peak_window_id": (
            str(peak_snapshot.get("window_id") or "")
            if peak_snapshot is not None
            else None
        ),
        "risk_trend": risk_trend,
        "observation_count": observation_count,
        "sufficient_history": sufficient_history,
        "insufficient_history": not sufficient_history,
        "feature_changes": feature_changes,
        "method": "max(current_refined_risk, historical_peak_risk)",
        "reassessed_risk_score": reassessed_score,
        "reassessed_risk_category": reassessed_category,
        "context_only": True,
        "replaces_current_risk": False,
        "changes_decisions": False,
        "disclaimer": (
            "Historical reassessment is contextual evidence only. It uses stored "
            "observations for this activity and does not replace the current model "
            "risk score or change ALLOW/VERIFY/BLOCK decisions."
        ),
    }


def _with_historical_reassessment(alert_record: Dict[str, Any]) -> Dict[str, Any]:
    """Return an alert copy with additive contextual reassessment data."""
    out = dict(alert_record)
    activity_id = str(out.get("activity_id") or "").strip()
    record = _ACTIVITIES.get(activity_id) if activity_id else None
    if record is not None:
        out["historical_reassessment"] = _historical_reassessment(record=record)
    else:
        out["historical_reassessment"] = _historical_reassessment(
            fallback_alert=out
        )
    return out


def _threat_verdict(detection_status: str) -> str:

    status = str(detection_status or "").upper()
    if status == "KNOWN ATTACK":
        return "KNOWN_ATTACK_PATTERN"
    if status == "ANOMALOUS":
        # An anomaly is evidence of deviation, NOT a confirmed attack.
        return "ANOMALOUS_UNVERIFIED"
    if status == "SUSPICIOUS":
        return "SUSPICIOUS_UNVERIFIED"
    return "NO_THREAT_VERDICT"


def _explain(
    activity_id: str,
    initial: Dict[str, Any],
    previous: Dict[str, Any],
    current: Dict[str, Any],
    window_id: str,
) -> str:
    verdict = _threat_verdict(current.get("detection_status", ""))
    base = (
        f"Activity {activity_id} was initially observed as {initial.get('risk_category')} risk "
        f"(score {_f(initial.get('refined_risk_score')):.1f}, decision "
        f"{initial.get('decision') or 'ALLOW'}) and allowed. It has now been re-analysed "
        f"(window {window_id or '—'}) and is {current.get('risk_category')} risk "
        f"(score {_f(current.get('refined_risk_score')):.1f}, decision "
        f"{current.get('decision') or '—'}, detection status "
        f"{current.get('detection_status') or 'UNKNOWN'}). "
        f"Behaviour deviation rose from {_f(initial.get('behaviour_deviation_score')):.1f} "
        f"to {_f(current.get('behaviour_deviation_score')):.1f}; the anomaly detector "
        f"scored {_f(current.get('anomaly_score')):.3f} with malicious probability "
        f"{_f(current.get('malicious_probability')):.3f}."
    )
    if verdict == "ANOMALOUS_UNVERIFIED":
        base += (
            " This is an anomalous deviation from normal behaviour, not a confirmed or "
            "verified attack."
        )
    elif verdict == "KNOWN_ATTACK_PATTERN":
        base += " The known-threat classifier matched a known attack pattern in this window."
    return base


def _summary(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Compact view used for the alert's previous/current sections."""
    return {
        "window_id": snapshot.get("window_id"),
        "timestamp": snapshot.get("timestamp"),
        "decision": snapshot.get("decision"),
        "risk_category": snapshot.get("risk_category"),
        "risk_score": snapshot.get("refined_risk_score"),
        "initial_risk_score": snapshot.get("initial_risk_score"),
        "detection_status": snapshot.get("detection_status"),
        "behaviour_deviation": snapshot.get("behaviour_deviation_score"),
        "behaviour_category": snapshot.get("behaviour_category"),
        "anomaly_score": snapshot.get("anomaly_score"),
        "malicious_probability": snapshot.get("malicious_probability"),
        "classification": snapshot.get("classification"),
    }


def _new_activity(
    activity_id: str, snapshot: Dict[str, Any]
) -> Dict[str, Any]:
    eligible = (
        snapshot["decision"] == "ALLOW" and snapshot["risk_category"] == "LOW"
    )
    return {
        "activity_id": activity_id,
        "first_seen": snapshot["timestamp"],
        "latest_observation": snapshot["timestamp"],
        "first_window_id": snapshot["window_id"],
        "latest_window_id": snapshot["window_id"],
        "observations": 1,
        # Original ALLOWED analysis - preserved as historical evidence and
        # never overwritten by later suspicious observations.
        "initial": dict(snapshot),
        # Activity behaviour baseline = the initial ALLOWED observation. It is
        # never updated from a suspicious observation.
        "baseline_features": dict(snapshot["behaviour_features"]),
        "baseline_risk_score": snapshot["refined_risk_score"],
        "post_allow_eligible": eligible,
        "phase": "MONITORED" if eligible else "OBSERVED",
        "ever_escalated": False,
        "current": dict(snapshot),
        "previous": None,
        "active_alert_id": None,
        "active_alert_rank": 0,
        "last_alert_snapshot": None,
        "alert_ids": [],
        "last_alert_at": None,
        # Bounded chronological observation history for backtracking.
        "observations_history": [dict(snapshot)],
        "status": "ALLOWED" if eligible else "INITIAL_SUSPICIOUS",
    }


def _activity_view(record: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "activity_id": record["activity_id"],
        "first_seen": record["first_seen"],
        "latest_observation": record["latest_observation"],
        "first_window_id": record["first_window_id"],
        "latest_window_id": record["latest_window_id"],
        "observations": record["observations"],
        "status": record["status"],
        "phase": record["phase"],
        "post_allow_eligible": record["post_allow_eligible"],
        "ever_escalated": record["ever_escalated"],
        "baseline_risk_score": record["baseline_risk_score"],
        "current_risk_score": record["current"]["refined_risk_score"],
        "current_risk_category": record["current"]["risk_category"],
        "current_decision": record["current"]["decision"],
        "current_detection_status": record["current"]["detection_status"],
        "current_behaviour_deviation": record["current"]["behaviour_deviation_score"],
        "alert_count": len(record["alert_ids"]),
        "active_alert_id": record["active_alert_id"],
        "last_alert_at": record["last_alert_at"],
        "original_analysis": dict(record["initial"]),
        "current_analysis": dict(record["current"]),
    }


def _store_alert(alert_record: Dict[str, Any]) -> None:
    _ALERTS[alert_record["alert_id"]] = alert_record
    while len(_ALERTS) > MAX_ALERTS:
        _ALERTS.popitem(last=False)


def _build_alert(
    record: Dict[str, Any],
    current: Dict[str, Any],
    previous: Dict[str, Any],
    changes: List[Dict[str, Any]],
    escalation_kind: str,
) -> Dict[str, Any]:
    now = current["timestamp"]
    initial = record["initial"]
    return {
        "alert_id": f"alert-{uuid.uuid4().hex[:12]}",
        "activity_id": record["activity_id"],
        "type": "BEHAVIOUR_CHANGE_AFTER_ALLOW",
        "escalation": escalation_kind,
        "severity": current["risk_category"],
        "detection_status": current["detection_status"],
        "threat_verdict": _threat_verdict(current["detection_status"]),
        "created_at": now,
        "updated_at": now,
        # Required correlation fields.
        "first_seen": record["first_seen"],
        "latest_observation": current["timestamp"],
        "previous": _summary(previous),
        "current": _summary(current),
        "behaviour_change": {
            "window_id": current["window_id"],
            "deviation_before": _f(initial.get("behaviour_deviation_score")),
            "deviation_after": _f(current.get("behaviour_deviation_score")),
            "deviation_delta": _f(current.get("behaviour_deviation_score"))
            - _f(initial.get("behaviour_deviation_score")),
            "risk_score_before": _f(initial.get("refined_risk_score")),
            "risk_score_after": _f(current.get("refined_risk_score")),
            "risk_score_delta": _f(current.get("refined_risk_score"))
            - _f(initial.get("refined_risk_score")),
            "feature_changes": list(changes),
        },
        "observation_count": record["observations"],
        "window_id": current["window_id"],
        "explanation": _explain(
            record["activity_id"], initial, previous, current, current["window_id"]
        ),
        # Both the original ALLOWED analysis and the updated analysis are
        # preserved for inspection.
        "original_analysis": dict(initial),
        "updated_analysis": dict(current),
        "active": True,
        "resolved_at": None,
        "resolved_reason": None,
        "superseded_by": None,
        # Human alert lifecycle (does not change candidate review status).
        "acknowledged": False,
        "acknowledged_at": None,
        "acknowledged_by": None,
        "acknowledgement_note": None,
        "lifecycle": [
            {"event": "CREATED", "timestamp": now, "actor": "system", "note": escalation_kind}
        ],
    }


def _deactivate_alert(
    alert_record: Dict[str, Any],
    timestamp: float,
    reason: str,
    superseded_by: Optional[str] = None,
) -> None:
    """Close an alert exactly once (idempotent)."""
    if not alert_record.get("active"):
        return
    alert_record["active"] = False
    alert_record["resolved_at"] = timestamp
    alert_record["updated_at"] = timestamp
    alert_record["resolved_reason"] = reason
    if superseded_by is not None:
        alert_record["superseded_by"] = superseded_by
    lifecycle = alert_record.setdefault("lifecycle", [])
    lifecycle.append(
        {
            "event": "SUPERSEDED" if superseded_by is not None else "RESOLVED",
            "timestamp": timestamp,
            "actor": "system",
            "note": reason,
        }
    )
    del lifecycle[:-LIFECYCLE_LIMIT]


def _resolve_incident_alerts(
    record: Dict[str, Any], keep_id: Optional[str], timestamp: float, reason: str
) -> None:
    """Close ALL active alerts of this activity except ``keep_id``.

    This is what prevents duplicate ACTIVE entries: an incident has at most one
    active alert, and every superseded/escalated alert is closed. It also closes
    any stale active alert left over from a previous incident so polling can
    never resurrect or duplicate it.
    """
    activity_id = record["activity_id"]
    for alert_record in _ALERTS.values():
        if alert_record.get("activity_id") != activity_id:
            continue
        if alert_record["alert_id"] == keep_id:
            continue
        _deactivate_alert(alert_record, timestamp, reason, superseded_by=keep_id)


def _refresh_alert(
    alert_record: Dict[str, Any],
    record: Dict[str, Any],
    current: Dict[str, Any],
    changes: List[Dict[str, Any]],
) -> None:
    """Update a continuing alert in place (dedup) without creating a new one."""
    alert_record["updated_at"] = current["timestamp"]
    alert_record["latest_observation"] = current["timestamp"]
    alert_record["observation_count"] = record["observations"]
    alert_record["current"] = _summary(current)
    alert_record["updated_analysis"] = dict(current)
    alert_record["severity"] = current["risk_category"]
    alert_record["detection_status"] = current["detection_status"]
    alert_record["threat_verdict"] = _threat_verdict(current["detection_status"])
    alert_record["window_id"] = current["window_id"]
    alert_record["explanation"] = _explain(
        record["activity_id"],
        record["initial"],
        alert_record["previous"],
        current,
        current["window_id"],
    )
    alert_record["behaviour_change"] = {
        "window_id": current["window_id"],
        "deviation_before": _f(record["initial"].get("behaviour_deviation_score")),
        "deviation_after": _f(current.get("behaviour_deviation_score")),
        "deviation_delta": _f(current.get("behaviour_deviation_score"))
        - _f(record["initial"].get("behaviour_deviation_score")),
        "risk_score_before": _f(record["initial"].get("refined_risk_score")),
        "risk_score_after": _f(current.get("refined_risk_score")),
        "risk_score_delta": _f(current.get("refined_risk_score"))
        - _f(record["initial"].get("refined_risk_score")),
        "feature_changes": list(changes),
    }


def observe(payload: Dict[str, Any], analysis: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Record one analysed observation and raise/dedup alerts as appropriate.

    Returns a small result describing what happened, or ``None`` when the
    window carries no stable ``activity_id`` (uncorrelated windows are not
    tracked).
    """
    if not isinstance(payload, dict) or not isinstance(analysis, dict):
        return None
    activity_id = str(payload.get("activity_id") or "").strip()
    if not activity_id:
        return None

    window_id = str(payload.get("window_id") or "")
    timestamp = _f(payload.get("timestamp")) or time.time()
    snapshot = _snapshot(analysis, window_id, timestamp)

    with _lock:
        record = _ACTIVITIES.get(activity_id)
        if record is None:
            record = _new_activity(activity_id, snapshot)
            _ACTIVITIES[activity_id] = record
            while len(_ACTIVITIES) > MAX_ACTIVITIES:
                _ACTIVITIES.popitem(last=False)
            return {"activity": _activity_view(record), "alert": None, "alert_created": False}

        record["observations"] += 1
        record["latest_observation"] = timestamp
        record["latest_window_id"] = window_id
        history = record.setdefault("observations_history", [])
        history.append(dict(snapshot))
        if len(history) > MAX_OBSERVATIONS_PER_ACTIVITY:
            del history[:-MAX_OBSERVATIONS_PER_ACTIVITY]
        previous = dict(record["current"])
        record["current"] = snapshot
        record["previous"] = previous

        changes = _compare_to_baseline(
            record["baseline_features"], snapshot["behaviour_features"]
        )
        rank = _rank(snapshot["risk_category"])
        increase = snapshot["refined_risk_score"] - record["baseline_risk_score"]
        escalated = (
            record["post_allow_eligible"]
            and rank >= ESCALATION_MIN_RANK
            and (
                snapshot["decision"] != "ALLOW"
                or increase >= MIN_ESCALATION_RISK_INCREASE
            )
        )

        alert_record: Optional[Dict[str, Any]] = None
        created = False

        if escalated:
            if record["phase"] != "ESCALATED":
                # New incident: the first significant change after an ALLOW.
                alert_record = _build_alert(
                    record, snapshot, record["initial"], changes, "INITIAL_CHANGE"
                )
                record["phase"] = "ESCALATED"
                record["ever_escalated"] = True
                record["active_alert_rank"] = rank
                record["last_alert_snapshot"] = snapshot
                _store_alert(alert_record)
                created = True
            elif rank > record["active_alert_rank"] or (
                snapshot["refined_risk_score"]
                - _f(record["last_alert_snapshot"].get("refined_risk_score"))
                >= MIN_ESCALATION_RISK_INCREASE
            ):
                # Meaningful escalation within the continuing incident. A new
                # alert is created (existing policy) but it SUPERSEDES the
                # previous one, which is closed rather than left ACTIVE.
                alert_record = _build_alert(
                    record,
                    snapshot,
                    record["last_alert_snapshot"],
                    changes,
                    "RISK_ESCALATION",
                )
                record["active_alert_rank"] = rank
                record["last_alert_snapshot"] = snapshot
                _store_alert(alert_record)
                created = True
            else:
                # Continuing change: update the existing alert, do not duplicate.
                alert_record = _ALERTS.get(record["active_alert_id"])
                if alert_record is not None and alert_record.get("active"):
                    _refresh_alert(alert_record, record, snapshot, changes)
                elif alert_record is None:
                    # Active alert was evicted from the bounded store: rebuild it
                    # so the incident is never silently lost. Still one alert.
                    alert_record = _build_alert(
                        record, snapshot, record["initial"], changes, "INITIAL_CHANGE"
                    )
                    _store_alert(alert_record)
                    created = True
            if created:
                # Close every other active alert for this activity (the alert it
                # replaces AND any stale one), then make this the single active
                # alert of the incident. This guarantees at most one ACTIVE
                # entry per activity and that polling cannot duplicate alerts.
                _resolve_incident_alerts(
                    record,
                    keep_id=alert_record["alert_id"],
                    timestamp=snapshot["timestamp"],
                    reason="SUPERSEDED",
                )
                record["active_alert_id"] = alert_record["alert_id"]
                record["alert_ids"].append(alert_record["alert_id"])
                record["last_alert_at"] = snapshot["timestamp"]
        else:
            # Behaviour is not escalating (stable or returned to normal).
            if record["phase"] == "ESCALATED":
                # Close ALL active alerts of the incident, not just the newest.
                _resolve_incident_alerts(
                    record,
                    keep_id=None,
                    timestamp=snapshot["timestamp"],
                    reason="RETURNED_TO_NORMAL",
                )
                record["phase"] = "MONITORED"
                record["active_alert_id"] = None
                record["active_alert_rank"] = 0
                record["last_alert_snapshot"] = None

        # Derive the human-facing monitoring status.
        if not record["post_allow_eligible"]:
            record["status"] = (
                "INITIAL_SUSPICIOUS" if rank >= ESCALATION_MIN_RANK else "OBSERVED"
            )
        elif record["phase"] == "ESCALATED":
            record["status"] = "ESCALATED"
        elif record["ever_escalated"]:
            record["status"] = "RETURNED_TO_NORMAL"
        else:
            record["status"] = "ALLOWED"

        return {
            "activity": _activity_view(record),
            "alert": alert_record,
            "alert_created": created,
        }


def activities() -> List[Dict[str, Any]]:
    """Tracked activities, most recently observed first."""
    with _lock:
        records = list(_ACTIVITIES.values())
    records.sort(key=lambda r: r["latest_observation"], reverse=True)
    return [_activity_view(r) for r in records]


def activity_detail(activity_id: Any) -> Dict[str, Any]:
    """One activity with its observations, alerts and historical backtracking."""
    key = str(activity_id or "").strip()
    if not key:
        raise KeyError("activity_id is required")
    with _lock:
        record = _ACTIVITIES.get(key)
        if record is None:
            raise KeyError(f"activity not found: {key}")
        activity = _activity_view(record)
        history = [dict(snap) for snap in record.get("observations_history", [])]
        related_alerts = [
            dict(a) for a in _ALERTS.values() if a.get("activity_id") == key
        ]
    related_alerts.sort(key=lambda a: a.get("created_at") or 0.0)
    history_sorted = sorted(history, key=lambda s: s.get("timestamp") or 0.0)
    initial = history_sorted[0] if history_sorted else record["initial"]
    scores = [_f(s.get("refined_risk_score")) for s in history_sorted]
    deviations = [_f(s.get("behaviour_deviation_score")) for s in history_sorted]
    peak_score = max(scores) if scores else _f(record["current"].get("refined_risk_score"))
    current_score = _f(record["current"].get("refined_risk_score"))
    peak_snapshot = max(
        history_sorted,
        key=lambda s: _f(s.get("refined_risk_score")),
        default=record["current"],
    )
    reassessed_score = max(current_score, peak_score)
    reassessed_category = (
        str(peak_snapshot.get("risk_category") or "UNKNOWN").upper()
        if peak_score > current_score
        else str(record["current"].get("risk_category") or "UNKNOWN").upper()
    )
    timeline = [
        {
            "window_id": snap.get("window_id"),
            "timestamp": snap.get("timestamp"),
            "risk_category": snap.get("risk_category"),
            "refined_risk_score": _f(snap.get("refined_risk_score")),
            "decision": snap.get("decision"),
            "detection_status": snap.get("detection_status"),
            "behaviour_deviation_score": _f(snap.get("behaviour_deviation_score")),
            "behaviour_category": snap.get("behaviour_category"),
            "feature_changes": _compare_to_baseline(
                record.get("baseline_features") or {}, snap.get("behaviour_features") or {}
            ),
        }
        for snap in history_sorted
    ]
    return {
        "activity": activity,
        "observations": history_sorted,
        "alerts": related_alerts,
        "historical_reassessment": _historical_reassessment(
            record=record, history=history_sorted
        ),
        "backtracking": {
            "initial": _summary(initial),
            "current": _summary(record["current"]),
            "timeline": timeline,
            "observation_count": len(history_sorted),
            "peak_risk_score": peak_score,
            "peak_risk_category": str(peak_snapshot.get("risk_category") or "UNKNOWN").upper(),
            "lowest_risk_score": min(scores) if scores else 0.0,
            "behaviour_deviation_range": {
                "min": min(deviations) if deviations else 0.0,
                "max": max(deviations) if deviations else 0.0,
            },
            "baseline_feature_changes": _compare_to_baseline(
                record.get("baseline_features") or {},
                record["current"].get("behaviour_features") or {},
            ),
            "reassessed_risk": {
                "score": reassessed_score,
                "category": reassessed_category,
                "method": "max(current_refined_risk, historical_peak_risk)",
                "note": "Historical context only; does not mutate the pipeline risk score.",
            },
        },
    }


def _find_alert(alert_id: Any) -> Dict[str, Any]:
    key = str(alert_id or "").strip()
    if not key:
        raise KeyError("alert_id is required")
    record = _ALERTS.get(key)
    if record is None:
        raise KeyError(f"alert not found: {key}")
    return record


def _lifecycle_event(alert_record: Dict[str, Any], event: str, actor: str, note: str) -> None:
    now = time.time()
    alert_record["updated_at"] = now
    lifecycle = alert_record.setdefault("lifecycle", [])
    lifecycle.append(
        {
            "event": event,
            "timestamp": now,
            "actor": str(actor or "dashboard-user"),
            "note": str(note or ""),
        }
    )
    del lifecycle[:-LIFECYCLE_LIMIT]


def acknowledge_alert(alert_id: Any, actor: str = "dashboard-user", note: str = "") -> Dict[str, Any]:
    with _lock:
        alert_record = _find_alert(alert_id)
        if not alert_record.get("acknowledged"):
            now = time.time()
            alert_record["acknowledged"] = True
            alert_record["acknowledged_at"] = now
            alert_record["acknowledged_by"] = str(actor or "dashboard-user")
            alert_record["acknowledgement_note"] = str(note or "")
            _lifecycle_event(alert_record, "ACKNOWLEDGED", actor, note)
        return _with_historical_reassessment(alert_record)


def resolve_alert(alert_id: Any, reason: str = "MANUALLY_RESOLVED", actor: str = "dashboard-user") -> Dict[str, Any]:
    with _lock:
        alert_record = _find_alert(alert_id)
        now = time.time()
        if alert_record.get("active"):
            alert_record["active"] = False
            alert_record["resolved_at"] = now
            alert_record["resolved_reason"] = str(reason or "MANUALLY_RESOLVED")
            _lifecycle_event(alert_record, "RESOLVED", actor, reason or "MANUALLY_RESOLVED")
        activity_id = alert_record.get("activity_id")
        record = _ACTIVITIES.get(activity_id) if activity_id else None
        if record is not None and record.get("active_alert_id") == alert_record.get("alert_id"):
            record["phase"] = "MONITORED"
            record["active_alert_id"] = None
            record["active_alert_rank"] = 0
            record["last_alert_snapshot"] = None
            record["status"] = "ACKNOWLEDGED" if alert_record.get("acknowledged") else "RESOLVED"
        return _with_historical_reassessment(alert_record)


def reopen_alert(alert_id: Any, reason: str = "REOPENED", actor: str = "dashboard-user") -> Dict[str, Any]:
    with _lock:
        alert_record = _find_alert(alert_id)
        if not alert_record.get("active"):
            now = time.time()
            alert_record["active"] = True
            alert_record["resolved_at"] = None
            alert_record["resolved_reason"] = None
            alert_record["superseded_by"] = None
            _lifecycle_event(alert_record, "REOPENED", actor, reason or "REOPENED")
        activity_id = alert_record.get("activity_id")
        record = _ACTIVITIES.get(activity_id) if activity_id else None
        if record is not None:
            record["phase"] = "ESCALATED"
            record["active_alert_id"] = alert_record.get("alert_id")
            record["active_alert_rank"] = _rank(alert_record.get("severity"))
            record["last_alert_snapshot"] = dict(record.get("current") or {})
            record["status"] = "ESCALATED"
        return _with_historical_reassessment(alert_record)


def alerts(active_only: bool = False) -> List[Dict[str, Any]]:
    """Alerts raised for previously allowed activities, newest first."""
    with _lock:
        records = list(_ALERTS.values())
        if active_only:
            records = [a for a in records if a.get("active")]
        records.sort(key=lambda a: a["created_at"], reverse=True)
        return [_with_historical_reassessment(a) for a in records]


def alert(alert_id: Any) -> Dict[str, Any]:
    key = str(alert_id or "").strip()
    if not key:
        raise KeyError("alert_id is required")
    with _lock:
        record = _ALERTS.get(key)
        if record is None:
            raise KeyError(f"alert not found: {key}")
        return _with_historical_reassessment(record)


def reset() -> None:
    """Clear all tracked state (test isolation only; never called by the API)."""
    with _lock:
        _ACTIVITIES.clear()
        _ALERTS.clear()


def runtime_snapshot() -> Dict[str, Any]:
    """Export activities, observation history and alerts for persistence."""
    with _lock:
        return {
            "activities": [copy.deepcopy(record) for record in _ACTIVITIES.values()],
            "alerts": [copy.deepcopy(record) for record in _ALERTS.values()],
        }


_REQUIRED_ACTIVITY_KEYS = (
    "first_seen",
    "latest_observation",
    "first_window_id",
    "latest_window_id",
    "observations",
    "status",
    "phase",
    "post_allow_eligible",
    "ever_escalated",
    "baseline_risk_score",
    "baseline_features",
    "alert_ids",
    "active_alert_id",
    "last_alert_at",
    "initial",
    "current",
)
_REQUIRED_SNAPSHOT_KEYS = (
    "refined_risk_score",
    "risk_category",
    "decision",
    "detection_status",
    "behaviour_deviation_score",
)
_REQUIRED_ALERT_KEYS = ("activity_id", "created_at", "current")


def _validate_activity_record(index: int, record: Any) -> str:
    if not isinstance(record, dict):
        raise ValueError(f"activity record {index} must be an object")
    activity_id = str(record.get("activity_id") or "").strip()
    if not activity_id:
        raise ValueError(f"activity record {index} requires activity_id")
    missing = [key for key in _REQUIRED_ACTIVITY_KEYS if key not in record]
    if missing:
        raise ValueError(
            f"activity record {index} missing required fields: {', '.join(missing)}"
        )
    if isinstance(record["observations"], bool) or not isinstance(
        record["observations"], int
    ) or record["observations"] < 0:
        raise ValueError(f"activity record {index} requires non-negative integer observations")
    if not isinstance(record["alert_ids"], list):
        raise ValueError(f"activity record {index} field 'alert_ids' must be a list")
    if not isinstance(record["baseline_features"], dict):
        raise ValueError(
            f"activity record {index} field 'baseline_features' must be an object"
        )
    for snap_field in ("initial", "current"):
        snap = record[snap_field]
        if not isinstance(snap, dict):
            raise ValueError(
                f"activity record {index} field {snap_field!r} must be an object"
            )
    snap_missing = [
        key for key in _REQUIRED_SNAPSHOT_KEYS if key not in record["current"]
    ]
    if snap_missing:
        raise ValueError(
            f"activity record {index} current snapshot missing required fields: "
            f"{', '.join(snap_missing)}"
        )
    return activity_id


def _validate_alert_record(index: int, alert_record: Any) -> str:
    if not isinstance(alert_record, dict):
        raise ValueError(f"alert record {index} must be an object")
    alert_id = str(alert_record.get("alert_id") or "").strip()
    if not alert_id:
        raise ValueError(f"alert record {index} requires alert_id")
    missing = [key for key in _REQUIRED_ALERT_KEYS if key not in alert_record]
    if missing:
        raise ValueError(
            f"alert record {index} missing required fields: {', '.join(missing)}"
        )
    if not str(alert_record.get("activity_id") or "").strip():
        raise ValueError(f"alert record {index} requires activity_id")
    created_at = alert_record["created_at"]
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)) or not math.isfinite(float(created_at)):
        raise ValueError(f"alert record {index} requires finite numeric created_at")
    if not isinstance(alert_record["current"], dict):
        raise ValueError(f"alert record {index} field 'current' must be an object")
    return alert_id


def prepare_runtime_snapshot_restore(data: Dict[str, Any]) -> Dict[str, Any]:
    """Build validated replacement activities/alerts without mutating globals."""
    if not isinstance(data, dict):
        raise ValueError("runtime snapshot must be an object")
    activities = data.get("activities", [])
    alerts = data.get("alerts", [])
    if not isinstance(activities, list):
        raise ValueError("runtime snapshot 'activities' must be a list")
    if not isinstance(alerts, list):
        raise ValueError("runtime snapshot 'alerts' must be a list")
    prepared_activities: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for index, record in enumerate(activities):
        activity_id = _validate_activity_record(index, record)
        prepared_activities[activity_id] = copy.deepcopy(record)
    while len(prepared_activities) > MAX_ACTIVITIES:
        prepared_activities.popitem(last=False)
    prepared_alerts: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for index, alert_record in enumerate(alerts):
        alert_id = _validate_alert_record(index, alert_record)
        prepared_alerts[alert_id] = copy.deepcopy(alert_record)
    while len(prepared_alerts) > MAX_ALERTS:
        prepared_alerts.popitem(last=False)
    return {"activities": prepared_activities, "alerts": prepared_alerts}


def capture_runtime_state() -> Dict[str, Any]:
    """Capture a deep copy of activities/alerts for rollback on failed restore."""
    with _lock:
        return {
            "activities": OrderedDict(
                (aid, copy.deepcopy(record)) for aid, record in _ACTIVITIES.items()
            ),
            "alerts": OrderedDict(
                (aid, copy.deepcopy(record)) for aid, record in _ALERTS.items()
            ),
        }


def apply_prepared_runtime_snapshot(prepared: Dict[str, Any]) -> None:
    """Atomically replace activities/alerts from a prepared snapshot."""
    with _lock:
        _ACTIVITIES.clear()
        _ACTIVITIES.update(copy.deepcopy(prepared["activities"]))
        _ALERTS.clear()
        _ALERTS.update(copy.deepcopy(prepared["alerts"]))


def restore_runtime_snapshot(data: Dict[str, Any]) -> None:
    """Replace in-memory activities/alerts from a validated snapshot."""
    apply_prepared_runtime_snapshot(prepare_runtime_snapshot_restore(data))
