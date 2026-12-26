"""Monitoring service: orchestrator control + the user-decision review workflow.

Phase 15 (user decisions) sits ON TOP of the unchanged Phase 3/4/5/7/8
pipeline. Nothing here re-implements inference, scaling, refinement or the
behaviour baseline:

    window -> window_analysis_service (existing pipeline) -> stored result
    user opens the Behaviour Analysis Report   -> review_report()
    user presses ALLOW / BLOCK                -> apply_action() records it
    user presses VERIFY                       -> one re-analysis of the same
                                                 stored controlled evidence
                                                 via analyze_window()

Safety rules enforced here:
  * an action is only accepted when the risk category permits it
    (LOW -> none, MEDIUM -> ALLOW/VERIFY/BLOCK, HIGH -> BLOCK);
  * VERIFY runs at most once per window (no verification loop);
  * user decisions never touch the trained models, the scaler, the
    41-feature mapping, the behaviour baseline or any dataset;
  * a BLOCK is an APPLICATION-LEVEL enforcement decision only - no OS
    firewall, no network blocking, no packet injection.
"""

from __future__ import annotations

import copy
import itertools
import logging
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Iterator, List, Tuple

from monitoring.controlled_source import ControlledTelemetrySource, SCENARIOS
from monitoring.replay_source import (
    DEFAULT_REPLAY_FILE,
    ReplayMetadataSource,
    ReplaySourceError,
    list_available_replays,
)
from monitoring.errors import MonitoringError
from monitoring.orchestrator import MonitoringOrchestrator
from monitoring.state import MonitorState
from backend.app.core.config import settings
from backend.app.services import activity_tracking_service
from backend.app.services import decision_journal
from backend.app.services import runtime_state_store
from backend.app.services import threat_service
from backend.app.services.window_analysis_service import (
    DETECTION_STATUSES,
    analyze_window,
)

logger = logging.getLogger(__name__)

__all__ = [
    "status",
    "set_source",
    "source_info",
    "persist_runtime_state",
    "runtime_snapshot",
    "restore_runtime_snapshot",
    "process_window",
    "start",
    "pause",
    "resume",
    "stop",
    "events",
    "active_events",
    "history_events",
    "remember_payload",
    "review_report",
    "apply_action",
    "verify_action",
    "actions_for",
    "next_scenario",
    "activities",
    "activity",
    "alerts",
    "alert",
    "acknowledge_alert",
    "resolve_alert",
    "reopen_alert",
    "incident_timeline",
    "tracking_reset",
    "VALID_ACTIONS",
    "ACTIONS_BY_RISK",
    "MAX_VERIFICATIONS",
    "AUTO_WINDOW_INTERVAL",
    "DETECTION_STATUSES",
    "LIST_STATES",
    "DEMO_ACTIVITY_ID",
]

# Stable activity identity used by the automatic controlled demonstration:
# every auto-produced window describes the SAME activity, so the pipeline sees
# NORMAL -> ALLOW -> (continued monitoring) -> behaviour change -> re-analysis
# -> ALERT without the user selecting anything. Manual windows get their own
# deterministic identity.
DEMO_ACTIVITY_ID = "ACT-CONTROLLED-DEMO"

# Automatic window production: while the monitor is RUNNING the controlled
# telemetry source keeps feeding windows through the existing pipeline by
# itself. The user never picks a scenario - the source cycles through the
# deterministic controlled scenarios internally.
AUTO_WINDOW_INTERVAL = float(settings.MONITORING_WINDOW_INTERVAL)

# Serialises window analysis (automatic and manual) so two windows are never
# analysed concurrently.
_PROCESS_LOCK = threading.Lock()

# Serialises user decisions so a window's lookup, validation, duplicate-action
# checks, review-state mutation, verification analysis and audit write happen as
# one atomic operation. Lock ordering is _ACTION_LOCK -> decision_journal
# ._write_lock (a leaf), and _ACTION_LOCK is never held together with
# _PROCESS_LOCK (the decision path never produces windows), so the two locks
# cannot deadlock.
_ACTION_LOCK = threading.Lock()
_AUTO_STOP = threading.Event()
_AUTO_THREAD: "threading.Thread | None" = None
# Log-once-per-failure-streak guard for _auto_loop, so a persistent fault does
# not repeat on every short tick. Written only by the single auto window thread.
_AUTO_FAILURE_LOGGED = False
_LAST_WINDOW_AT = 0.0
_SCENARIO_CYCLE: "Iterator[str]" = itertools.cycle(SCENARIOS)

# Active backend monitoring source. Default remains the existing controlled
# scenario source; replay is strictly an allowlisted metadata source.
_SOURCE_TYPE = "controlled"
_REPLAY_FILE: "str | None" = None
_REPLAY_PROVENANCE: "Dict[str, Any] | None" = None
SOURCE_TYPES: Tuple[str, ...] = ("controlled", "replay")

VALID_ACTIONS: Tuple[str, ...] = ("ALLOW", "VERIFY", "BLOCK")
MAX_VERIFICATIONS = 1

# LIST state of a window drives its enforcement badge in the monitoring list:
#   ACTIVE   - unresolved, still in the monitoring list (no user decision yet)
#   ALLOWED  - decision recorded, still visible in the monitoring list
#   VERIFIED - one verification ran, still in the monitoring list
#   BLOCKED  - application-level block recorded IN PLACE: the record stays in
#              the monitoring list and is never deleted (history still lists it)
LIST_STATES: Tuple[str, ...] = ("ACTIVE", "ALLOWED", "BLOCKED", "VERIFIED")

# Actions a USER may take once the Behaviour Analysis Report is open.
# LOW windows require no user security action (CLOSE only).
ACTIONS_BY_RISK: Dict[str, Tuple[str, ...]] = {
    "LOW": ("CLOSE",),
    "MEDIUM": ("ALLOW", "VERIFY", "BLOCK"),
    "HIGH": ("BLOCK",),
    "UNKNOWN": ("CLOSE",),
}

_RECOMMENDATIONS: Dict[str, Tuple[str, str]] = {
    "LOW": (
        "CLOSE",
        "Low-risk activity: no user security action is required. Close the report.",
    ),
    "MEDIUM": (
        "ALLOW / VERIFY / BLOCK",
        "Suspicious activity: review the evidence, then allow it, request one "
        "verification re-analysis, or block it.",
    ),
    "HIGH": (
        "BLOCK",
        "High-risk activity: blocking is the only user action offered for this window.",
    ),
    "UNKNOWN": (
        "CLOSE",
        "Window analysis is unavailable, so no user security action can be taken.",
    ),
}

_PAYLOAD_STORE_LIMIT = 500
_WINDOW_PAYLOADS: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()


def remember_payload(payload: Dict[str, Any]) -> None:
    """Store the controlled evidence of a window so VERIFY can re-analyse it."""
    if not isinstance(payload, dict):
        return
    wid = str(payload.get("window_id") or "").strip()
    if not wid:
        return
    _WINDOW_PAYLOADS[wid] = payload
    _WINDOW_PAYLOADS.move_to_end(wid)
    while len(_WINDOW_PAYLOADS) > _PAYLOAD_STORE_LIMIT:
        _WINDOW_PAYLOADS.popitem(last=False)


def _analyze_and_store(payload: Dict[str, Any]) -> Dict[str, Any]:
    remember_payload(payload)
    result = analyze_window(payload)
    # TKB (best-effort): record an eligible candidate after successful analysis.
    # Never breaks window analysis/monitoring and never auto-verifies.
    try:
        threat_service.record_window_candidate(payload, result)
    except Exception:
        logger.warning(
            "threat candidate recording failed for window %s",
            payload.get("window_id"),
            exc_info=True,
        )
    # CORE IDEA 2: every correlated observation is fed to the activity tracker,
    # which compares it with the activity's allowed baseline and raises a
    # deduplicated alert when the behaviour changes significantly. This never
    # touches the models, scaler or behaviour baseline.
    try:
        activity_tracking_service.observe(payload, result)
    except Exception:
        # Tracking must never break window analysis.
        logger.warning(
            "activity tracking failed for window %s",
            payload.get("window_id"),
            exc_info=True,
        )
        pass
    return result


MON = MonitoringOrchestrator(analyzer=_analyze_and_store)


def source_info() -> Dict[str, Any]:
    """Describe the active monitoring source and any replay provenance."""
    replay = copy.deepcopy(_REPLAY_PROVENANCE) if _SOURCE_TYPE == "replay" else None
    return {
        "type": _SOURCE_TYPE,
        "label": "replay" if _SOURCE_TYPE == "replay" else "controlled",
        "replay": replay,
        "available_replay_files": list_available_replays(),
    }


def set_source(source_type: Any, replay_file: Any = None) -> Dict[str, Any]:
    """Select the controlled scenario source or an allowlisted replay file."""
    global _SOURCE_TYPE, _REPLAY_FILE, _REPLAY_PROVENANCE
    kind = str(source_type or "").strip().lower()
    if kind not in SOURCE_TYPES:
        raise MonitoringError(
            f"invalid source_type: {source_type!r}; expected one of {', '.join(SOURCE_TYPES)}"
        )
    if MON.state != MonitorState.STOPPED:
        raise MonitoringError("stop monitoring before changing the source")

    if kind == "controlled":
        with _PROCESS_LOCK:
            _SOURCE_TYPE = "controlled"
            _REPLAY_FILE = None
            _REPLAY_PROVENANCE = None
        persist_runtime_state()
        return {"source": source_info(), "source_type": _SOURCE_TYPE}

    name = str(replay_file or DEFAULT_REPLAY_FILE).strip()
    try:
        replay = ReplayMetadataSource(file_name=name)
    except ReplaySourceError as exc:
        raise MonitoringError(str(exc)) from exc
    with _PROCESS_LOCK:
        _SOURCE_TYPE = "replay"
        _REPLAY_FILE = replay.file_name
        _REPLAY_PROVENANCE = copy.deepcopy(replay.provenance)
    persist_runtime_state()
    return {"source": source_info(), "source_type": _SOURCE_TYPE}


def _source_for_window(scenario: Any, activity_id: Any) -> Any:
    """Build the source for one window without changing existing scenarios."""
    if _SOURCE_TYPE == "replay":
        try:
            return ReplayMetadataSource(file_name=_REPLAY_FILE or DEFAULT_REPLAY_FILE)
        except ReplaySourceError as exc:
            raise MonitoringError(str(exc)) from exc
    return ControlledTelemetrySource(scenario, activity_id=activity_id)


def status() -> dict:
    out = MON.status()
    out["runtime_state"] = runtime_state_store.status_summary()
    out["source"] = source_info()
    out["source_type"] = _SOURCE_TYPE
    return out


def persist_runtime_state() -> bool:
    """Best-effort runtime snapshot save; never changes the action outcome."""
    try:
        runtime_state_store.save_state()
        return True
    except Exception:
        logger.warning(
            "runtime state snapshot save failed; monitoring outcome unchanged",
            exc_info=True,
        )
        return False


def _prepare_source_snapshot(source_data: Any) -> Dict[str, Any]:
    """Validate persisted source metadata; fall back safely to controlled."""
    if source_data is None:
        return {
            "source_type": "controlled",
            "replay_file": None,
            "replay_provenance": None,
            "fallback": False,
            "detail": "",
        }
    if not isinstance(source_data, dict):
        logger.warning("runtime snapshot source metadata is invalid; using controlled source")
        return {
            "source_type": "controlled",
            "replay_file": None,
            "replay_provenance": None,
            "fallback": True,
            "detail": "invalid source metadata; using controlled source",
        }
    raw_type = str(
        source_data.get("source_type") or source_data.get("type") or "controlled"
    ).strip().lower()
    raw_file = source_data.get("replay_file")
    if raw_type == "controlled":
        return {
            "source_type": "controlled",
            "replay_file": None,
            "replay_provenance": None,
            "fallback": False,
            "detail": "",
        }
    if raw_type != "replay":
        logger.warning(
            "runtime snapshot has unknown source_type %r; using controlled source",
            raw_type,
        )
        return {
            "source_type": "controlled",
            "replay_file": None,
            "replay_provenance": None,
            "fallback": True,
            "detail": f"invalid source_type {raw_type!r}; using controlled source",
        }
    name = str(raw_file or "").strip()
    try:
        replay = ReplayMetadataSource(file_name=name)
    except ReplaySourceError as exc:
        logger.warning(
            "runtime snapshot replay source %r is unavailable (%s); using controlled source",
            name,
            exc,
        )
        return {
            "source_type": "controlled",
            "replay_file": None,
            "replay_provenance": None,
            "fallback": True,
            "detail": f"replay source unavailable: {exc}; using controlled source",
        }
    return {
        "source_type": "replay",
        "replay_file": replay.file_name,
        "replay_provenance": copy.deepcopy(replay.provenance),
        "fallback": False,
        "detail": "",
    }


def runtime_snapshot() -> Dict[str, Any]:
    """Export stored windows, safe window payloads, and source selection."""
    with _PROCESS_LOCK:
        windows = copy.deepcopy(list(MON.results))
        payloads = {
            str(wid): copy.deepcopy(payload)
            for wid, payload in _WINDOW_PAYLOADS.items()
        }
        source = {
            "source_type": _SOURCE_TYPE,
            "replay_file": _REPLAY_FILE if _SOURCE_TYPE == "replay" else None,
        }
    return {"windows": windows, "window_payloads": payloads, "source": source}


def prepare_runtime_snapshot_restore(data: Dict[str, Any]) -> Dict[str, Any]:
    """Build validated replacement monitoring state without mutating globals."""
    if not isinstance(data, dict):
        raise ValueError("runtime snapshot must be an object")
    windows = data.get("windows", [])
    payloads = data.get("window_payloads", {})
    if not isinstance(windows, list):
        raise ValueError("runtime snapshot 'windows' must be a list")
    if not isinstance(payloads, dict):
        raise ValueError("runtime snapshot 'window_payloads' must be an object")
    new_results: List[Dict[str, Any]] = []
    for index, win in enumerate(windows):
        if not isinstance(win, dict):
            raise ValueError(f"window record {index} must be an object")
        if not str(win.get("window_id") or "").strip():
            raise ValueError(f"window record {index} requires window_id")
        new_results.append(copy.deepcopy(win))
    new_payloads: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for wid, payload in payloads.items():
        if not isinstance(payload, dict):
            raise ValueError(f"window payload {wid!r} must be an object")
        key = str(payload.get("window_id") or wid or "").strip()
        if not key:
            raise ValueError("window payload requires window_id")
        new_payloads[key] = copy.deepcopy(payload)
        new_payloads.move_to_end(key)
    while len(new_payloads) > _PAYLOAD_STORE_LIMIT:
        new_payloads.popitem(last=False)
    return {
        "windows": new_results,
        "window_payloads": new_payloads,
        "source": _prepare_source_snapshot(data.get("source")),
    }


def capture_runtime_restore_point() -> Dict[str, Any]:
    """Capture current in-memory monitoring state for rollback on failed restore."""
    with _PROCESS_LOCK:
        return {
            "windows": copy.deepcopy(list(MON.results)),
            "window_payloads": copy.deepcopy(dict(_WINDOW_PAYLOADS)),
            "events": list(MON.events),
            "source": {
                "source_type": _SOURCE_TYPE,
                "replay_file": _REPLAY_FILE if _SOURCE_TYPE == "replay" else None,
                "replay_provenance": copy.deepcopy(_REPLAY_PROVENANCE)
                if _SOURCE_TYPE == "replay"
                else None,
                "fallback": False,
                "detail": "",
            },
        }


def apply_prepared_runtime_snapshot(prepared: Dict[str, Any]) -> None:
    """Apply validated monitoring state and force STOPPED."""
    global _LAST_WINDOW_AT, _SOURCE_TYPE, _REPLAY_FILE, _REPLAY_PROVENANCE
    _halt_auto_thread()
    MON.stop()
    MON.state = MonitorState.STOPPED
    with _PROCESS_LOCK:
        MON.results[:] = [copy.deepcopy(win) for win in prepared["windows"]]
        MON.events.clear()
        _WINDOW_PAYLOADS.clear()
        for wid, payload in prepared["window_payloads"].items():
            _WINDOW_PAYLOADS[wid] = copy.deepcopy(payload)
        source = prepared["source"]
        _SOURCE_TYPE = source["source_type"]
        _REPLAY_FILE = source["replay_file"]
        _REPLAY_PROVENANCE = copy.deepcopy(source.get("replay_provenance"))
    _LAST_WINDOW_AT = 0.0


def restore_runtime_restore_point(point: Dict[str, Any]) -> None:
    """Roll back monitoring memory to a previously captured restore point."""
    global _LAST_WINDOW_AT, _SOURCE_TYPE, _REPLAY_FILE, _REPLAY_PROVENANCE
    _halt_auto_thread()
    MON.stop()
    MON.state = MonitorState.STOPPED
    with _PROCESS_LOCK:
        MON.results[:] = [copy.deepcopy(win) for win in point["windows"]]
        MON.events[:] = list(point["events"])
        _WINDOW_PAYLOADS.clear()
        for wid, payload in point["window_payloads"].items():
            _WINDOW_PAYLOADS[wid] = copy.deepcopy(payload)
        source = point["source"]
        _SOURCE_TYPE = source["source_type"]
        _REPLAY_FILE = source["replay_file"]
        _REPLAY_PROVENANCE = copy.deepcopy(source.get("replay_provenance"))
    _LAST_WINDOW_AT = 0.0


def restore_runtime_snapshot(data: Dict[str, Any]) -> None:
    """Replace stored windows/payloads/source and force STOPPED monitoring state."""
    apply_prepared_runtime_snapshot(prepare_runtime_snapshot_restore(data))


def next_scenario() -> str:
    """Next controlled scenario of the internal deterministic cycle.

    The cycle is INTERNAL to the controlled source: the user never selects a
    scenario, they only start/stop monitoring.
    """
    global _SCENARIO_CYCLE
    try:
        return str(next(_SCENARIO_CYCLE))
    except StopIteration:
        _SCENARIO_CYCLE = itertools.cycle(SCENARIOS)
        return str(next(_SCENARIO_CYCLE))


def _produce_window(scenario: str) -> Dict[str, Any]:
    """Analyse ONE controlled window (manual or automatic) under the lock."""
    global _LAST_WINDOW_AT
    with _PROCESS_LOCK:
        MON.source = _source_for_window(
            scenario, activity_id=f"ACT-MANUAL-{str(scenario).upper()}"
        )
        res = MON.process_window()
        _LAST_WINDOW_AT = time.time()
    persist_runtime_state()
    return res


def process_window(scenario: str = "NORMAL") -> dict:
    """Manual/deterministic window (POST /monitoring/process)."""
    return _produce_window(scenario)


def _auto_tick() -> float:
    return max(0.02, min(0.5, AUTO_WINDOW_INTERVAL / 4.0))


def _auto_process() -> None:
    """Produce one window automatically when the monitor is RUNNING."""
    global _LAST_WINDOW_AT
    with _PROCESS_LOCK:
        if MON.state != MonitorState.RUNNING:
            return
        # Rate limit applies to AUTOMATIC windows only, and is measured from
        # the last window of any kind so a manual window is never raced.
        if time.time() - _LAST_WINDOW_AT < AUTO_WINDOW_INTERVAL:
            return
        # The automatic demonstration observes ONE stable controlled activity
        # across the internal scenario cycle (NORMAL -> SUSPICIOUS ->
        # HIGH_RISK -> ANOMALOUS), so Core Idea 2 is exercised automatically.
        MON.source = (
            _source_for_window("NORMAL", activity_id=DEMO_ACTIVITY_ID)
            if _SOURCE_TYPE == "replay"
            else ControlledTelemetrySource(
                next_scenario(), activity_id=DEMO_ACTIVITY_ID
            )
        )
        MON.process_window()
        _LAST_WINDOW_AT = time.time()
    persist_runtime_state()


def _auto_loop() -> None:
    global _AUTO_FAILURE_LOGGED
    while not _AUTO_STOP.is_set():
        try:
            if MON.state == MonitorState.RUNNING:
                _auto_process()
            # A clean iteration ends the failure streak, so the next fault logs once.
            _AUTO_FAILURE_LOGGED = False
        except Exception:
            # Automatic production never crashes the API; failures surface as
            # MONITORING_ERROR results inside the stored window instead.
            if not _AUTO_FAILURE_LOGGED:
                logger.warning(
                    "automatic window production failed; "
                    "further repeats in this failure streak are suppressed",
                    exc_info=True,
                )
                _AUTO_FAILURE_LOGGED = True
            pass
        _AUTO_STOP.wait(_auto_tick())


def _ensure_auto_thread() -> None:
    global _AUTO_THREAD
    if _AUTO_THREAD is not None and _AUTO_THREAD.is_alive():
        return
    _AUTO_STOP.clear()
    _AUTO_THREAD = threading.Thread(
        target=_auto_loop, name="monitoring-auto-window", daemon=True
    )
    _AUTO_THREAD.start()


def _halt_auto_thread() -> None:
    _AUTO_STOP.set()
    thread = _AUTO_THREAD
    if thread is not None and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=2.0)


def start() -> dict:
    """Start monitoring: the controlled source then feeds windows itself."""
    MON.start()
    global _LAST_WINDOW_AT, _SCENARIO_CYCLE
    _LAST_WINDOW_AT = 0.0
    _SCENARIO_CYCLE = itertools.cycle(SCENARIOS)
    _ensure_auto_thread()
    return {"state": MON.state.value}


def pause() -> dict:
    MON.pause()
    return {"state": MON.state.value}


def resume() -> dict:
    MON.resume()
    return {"state": MON.state.value}


def stop() -> dict:
    """Stop producing windows; stored results, models and baselines stay."""
    MON.stop()
    _halt_auto_thread()
    persist_runtime_state()
    return {"state": MON.state.value}


def events() -> list:
    """Every stored window - active AND history. Full audit/regression feed."""
    with _PROCESS_LOCK:
        return [r for r in MON.results]


def _list_status(win: Dict[str, Any]) -> str:
    review = win.get("user_review")
    if not isinstance(review, dict):
        return "ACTIVE"
    value = str(review.get("list_status") or "ACTIVE").upper()
    return value if value in LIST_STATES else "ACTIVE"


def active_events() -> list:
    """ACTIVE MONITORING: every stored window, including BLOCKED records.

    A user BLOCK updates the record's enforcement status in place; it never
    removes the activity from the monitoring list.
    """
    with _PROCESS_LOCK:
        return list(MON.results)


def history_events() -> list:
    """HISTORY view: BLOCKED records, kept for audit after an in-place block."""
    with _PROCESS_LOCK:
        return [r for r in MON.results if _list_status(r) == "BLOCKED"]


# ---------------------------------------------------------------------------
# CORE IDEA 2: activities tracked after being allowed + behaviour-change alerts
# ---------------------------------------------------------------------------


def activities() -> list:
    """Tracked activities (one entry per stable activity identity)."""
    return activity_tracking_service.activities()


def alerts() -> list:
    """Behaviour-change alerts for previously ALLOWED activities (newest first)."""
    return activity_tracking_service.alerts()


def alert(alert_id: Any) -> Dict[str, Any]:
    """One alert with its original and updated analysis, or a 400 if missing."""
    try:
        return activity_tracking_service.alert(alert_id)
    except KeyError as exc:
        raise MonitoringError(str(exc.args[0]) if exc.args else "alert not found")


def activity(activity_id: Any) -> Dict[str, Any]:
    """One activity with observations, alerts and historical backtracking."""
    try:
        return activity_tracking_service.activity_detail(activity_id)
    except KeyError as exc:
        raise MonitoringError(str(exc.args[0]) if exc.args else "activity not found")


def acknowledge_alert(alert_id: Any, actor: str = "dashboard-user", note: str = "") -> Dict[str, Any]:
    try:
        result = activity_tracking_service.acknowledge_alert(alert_id, actor=actor, note=note)
    except KeyError as exc:
        raise MonitoringError(str(exc.args[0]) if exc.args else "alert not found")
    persist_runtime_state()
    return result


def resolve_alert(alert_id: Any, reason: str = "MANUALLY_RESOLVED", actor: str = "dashboard-user") -> Dict[str, Any]:
    try:
        result = activity_tracking_service.resolve_alert(alert_id, reason=reason, actor=actor)
    except KeyError as exc:
        raise MonitoringError(str(exc.args[0]) if exc.args else "alert not found")
    persist_runtime_state()
    return result


def reopen_alert(alert_id: Any, reason: str = "REOPENED", actor: str = "dashboard-user") -> Dict[str, Any]:
    try:
        result = activity_tracking_service.reopen_alert(alert_id, reason=reason, actor=actor)
    except KeyError as exc:
        raise MonitoringError(str(exc.args[0]) if exc.args else "alert not found")
    persist_runtime_state()
    return result


def tracking_reset() -> None:
    """Clear activity/alert tracking state (test isolation only)."""
    activity_tracking_service.reset()


# ---------------------------------------------------------------------------
# User-decision review workflow
# ---------------------------------------------------------------------------


def _f(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):
        return default
    return out


def actions_for(risk_level: Any) -> List[str]:
    """Actions the user may take for a risk level (LOW -> CLOSE only)."""
    return list(ACTIONS_BY_RISK.get(str(risk_level or "UNKNOWN").upper(), ("CLOSE",)))


def _find_window(window_id: Any) -> Dict[str, Any]:
    wid = str(window_id or "").strip()
    if not wid:
        raise MonitoringError("window_id is required")
    for win in reversed(MON.results):
        if str(win.get("window_id")) == wid:
            return win
    raise MonitoringError(f"window not found: {wid}")


def _review_state(win: Dict[str, Any]) -> Dict[str, Any]:
    """Original analysis evidence captured when the review record is created."""
    review = win.get("user_review")
    if not isinstance(review, dict):
        review = {
            "original_risk": str(win.get("risk_category") or "UNKNOWN"),
            "original_risk_score": _f(win.get("refined_risk_score")),
            "original_behaviour_deviation": _f(win.get("behaviour_deviation_score")),
            "verification_risk": None,
            "verification_risk_score": None,
            "verified_behaviour_deviation": None,
            "verification_count": 0,
            "user_action": None,
            "status": "pending",
            # Application-level decision state of this window:
            # PENDING -> USER_ALLOWED / USER_BLOCKED (or VERIFIED after the
            # single verification re-analysis).
            "decision_state": "PENDING",
            # ACTIVE / ALLOWED / BLOCKED / VERIFIED list state driving the
            # active-monitoring vs security-history split.
            "list_status": "ACTIVE",
            "decision_trace": dict(win.get("decision_trace") or {}),
            "timestamps": {"created_at": time.time(), "verified_at": None, "action_at": None},
        }
        win["user_review"] = review
    review.setdefault("decision_state", "PENDING")
    review.setdefault("list_status", "ACTIVE")
    review.setdefault("original_risk_score", _f(win.get("refined_risk_score")))
    review.setdefault("verification_risk_score", None)
    return review


def _effective_risk(win: Dict[str, Any]) -> str:
    review = win.get("user_review") or {}
    if int(review.get("verification_count") or 0) > 0 and review.get("verification_risk"):
        return str(review["verification_risk"])
    return str(win.get("risk_category") or "UNKNOWN").upper()


def _validate_action(win: Dict[str, Any], action: Any) -> Tuple[str, str]:
    if not isinstance(action, str) or not action.strip():
        raise MonitoringError("invalid action: expected one of ALLOW, VERIFY, BLOCK")
    act = action.strip().upper()
    if act not in VALID_ACTIONS:
        raise MonitoringError(
            f"invalid action: {action!r}; expected one of ALLOW, VERIFY, BLOCK"
        )
    risk = _effective_risk(win)
    allowed = actions_for(risk)
    if act not in allowed:
        raise MonitoringError(
            f"{risk} windows do not permit the {act} action; "
            f"permitted actions: {', '.join(allowed) or 'none'}"
        )
    return act, risk


def _baseline_rows(analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
    deviations = analysis.get("behaviour_feature_deviations") or {}
    rows: List[Dict[str, Any]] = []
    for name, dev in deviations.items():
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
    rows.sort(key=lambda r: r["normalized_deviation"], reverse=True)
    return rows


def _recommendation(risk: str) -> Tuple[str, str]:
    return _RECOMMENDATIONS.get(
        risk, _RECOMMENDATIONS["UNKNOWN"]
    )


def build_report(win: Dict[str, Any], analysis: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Build the Behaviour Analysis Report shown to the user."""
    a = analysis or win
    review = _review_state(win)
    risk = _effective_risk(win)
    recommendation, detail = _recommendation(risk)
    verification_count = int(review.get("verification_count") or 0)
    verification: Dict[str, Any] | None = None
    if verification_count > 0:
        verification = {
            "count": verification_count,
            "original_risk": review.get("original_risk"),
            "original_risk_score": review.get("original_risk_score"),
            "verification_risk": review.get("verification_risk"),
            "verification_risk_score": review.get("verification_risk_score"),
            "original_behaviour_deviation": review.get("original_behaviour_deviation"),
            "verified_behaviour_deviation": review.get("verified_behaviour_deviation"),
            "user_action": review.get("user_action"),
            "timestamps": dict(review.get("timestamps") or {}),
            "decision_trace": dict(review.get("decision_trace") or {}),
        }

    return {
        "window_id": str(win.get("window_id")),
        "timestamp": _f(win.get("timestamp")),
        "source_scenario": win.get("source_scenario"),
        # Risk summary
        "risk_level": risk,
        # Automatic detection/behaviour status (not a risk level, not user-set)
        "detection_status": str(a.get("detection_status") or "UNKNOWN"),
        "risk_score": _f(a.get("refined_risk_score")),
        "initial_risk_score": _f(a.get("initial_risk_score")),
        "behavioural_adjustment": _f(a.get("behavioural_adjustment")),
        "malicious_probability": _f(a.get("malicious_probability")),
        "anomaly_score": _f(a.get("anomaly_score")),
        "classification": str(a.get("classification") or ""),
        # Behaviour analysis
        "behaviour_deviation": _f(a.get("behaviour_deviation_score")),
        "behaviour_category": str(a.get("behaviour_category") or "UNKNOWN"),
        "behavioural_features": dict(a.get("behaviour_features") or {}),
        "baseline_comparison": _baseline_rows(a),
        # Feature availability/imputation accounting, when the window analysis
        # published it upstream. Never invented here.
        "feature_availability": dict(a.get("feature_availability") or {}),
        # Compact GCAE attribution (model-scaled feature space). An anomaly is
        # not proof of attack; this explains reconstruction error only.
        "anomaly_explanation": dict(
            a.get("anomaly_explanation") or win.get("anomaly_explanation") or {}
        ),
        # Evidence + explanation
        "suspicious_indicators": list(
            a.get("behaviour_top_contributors") or win.get("top_contributors") or []
        ),
        "reasons": list(a.get("reasons") or []),
        "decision_trace": dict(a.get("decision_trace") or {}),
        "system_decision": str(a.get("decision") or ""),
        # Recommendation + user actions
        "recommendation": recommendation,
        "recommendation_detail": detail,
        "allowed_actions": actions_for(risk),
        "user_action": review.get("user_action"),
        "decision_state": review.get("decision_state") or "PENDING",
        "list_status": review.get("list_status") or "ACTIVE",
        "status": str(review.get("status") or "pending"),
        # Verification record
        "original_risk": review.get("original_risk"),
        "original_risk_score": review.get("original_risk_score"),
        "original_behaviour_deviation": review.get("original_behaviour_deviation"),
        "verification_risk": review.get("verification_risk"),
        "verification_risk_score": review.get("verification_risk_score"),
        "verified_behaviour_deviation": review.get("verified_behaviour_deviation"),
        "verification_count": verification_count,
        "verified": verification_count > 0,
        "verification": verification,
        "user_review": dict(review),
        # Linked Stage 4 controlled sandbox verification evidence, when present.
        "sandbox_verification": dict(win.get("sandbox_verification") or {}),
        "monitoring_state": MON.state.value,
    }


def review_report(window_id: Any) -> Dict[str, Any]:
    return build_report(_find_window(window_id))


def _verify_window(win: Dict[str, Any]) -> Dict[str, Any]:
    """Run ONE extra analysis of the stored controlled evidence (no retraining)."""
    review = _review_state(win)
    if int(review.get("verification_count") or 0) >= MAX_VERIFICATIONS:
        raise MonitoringError(
            f"window {win.get('window_id')} has already been verified; "
            f"maximum of {MAX_VERIFICATIONS} verification analysis per window"
        )
    wid = str(win.get("window_id"))
    payload = _WINDOW_PAYLOADS.get(wid)
    if not isinstance(payload, dict):
        raise MonitoringError(
            f"stored behavioural evidence for window {wid} is unavailable; verification cannot run"
        )
    try:
        fresh = analyze_window(payload)
    except Exception as exc:  # reported as a client-visible error, never a 500
        logger.warning(
            "verification analysis failed for window %s",
            wid,
            exc_info=True,
        )
        raise MonitoringError(f"verification analysis failed: {exc}")

    review["verification_count"] = int(review.get("verification_count") or 0) + 1
    review["verification_risk"] = str(fresh.get("risk_category") or "UNKNOWN").upper()
    review["verification_risk_score"] = _f(fresh.get("refined_risk_score"))
    review["verified_behaviour_deviation"] = _f(fresh.get("behaviour_deviation_score"))
    review["user_action"] = "VERIFY"
    review["status"] = "verified"
    review["decision_state"] = "VERIFIED"
    review["list_status"] = "VERIFIED"
    review.setdefault("timestamps", {})["verified_at"] = time.time()
    win["verification_analysis"] = dict(fresh)
    return fresh


def _action_payload(
    win: Dict[str, Any],
    action: str,
    status_value: str,
    message: str,
    notice: str,
    analysis: Dict[str, Any],
    review: Dict[str, Any],
) -> Dict[str, Any]:
    report = build_report(win, analysis=analysis)
    list_status = str(review.get("list_status") or "ACTIVE")
    return {
        "window_id": str(win.get("window_id")),
        "action": action,
        "status": status_value,
        "message": message,
        "notice": notice,
        "risk_level": report["risk_level"],
        "original_risk": review.get("original_risk"),
        "allowed_actions": report["allowed_actions"],
        "user_action": review.get("user_action"),
        "decision_state": review.get("decision_state") or "PENDING",
        "list_status": list_status,
        # A BLOCK is recorded in place: the record is never removed from the
        # active monitoring list.
        "removed_from_active": False,
        "detection_status": report["detection_status"],
        "status_detail": review.get("status"),
        "verification_count": int(review.get("verification_count") or 0),
        "verification": report["verification"],
        "analysis": report,
        "monitoring_state": MON.state.value,
    }


def _record_decision(payload: Dict[str, Any]) -> None:
    """Append one audit record for a successful review decision.

    Best-effort by contract: any failure is reported by the journal and must
    never alter the action outcome or crash monitoring.
    """
    try:
        decision_journal.append_decision(payload)
    except Exception:
        logger.warning("user decision audit write failed; action outcome unchanged")


def apply_action(window_id: Any, action: Any) -> Dict[str, Any]:
    """Record a user decision, or run the single verification re-analysis.

    The whole operation is held under ``_ACTION_LOCK`` so the duplicate checks,
    the review-state mutation and the audit write are atomic for the window: two
    concurrent VERIFY calls cannot both pass ``MAX_VERIFICATIONS`` and two
    concurrent BLOCK calls cannot both pass the "already BLOCKED" check.
    ``verify_action`` delegates here and must NOT take the lock itself (it is a
    plain, non-reentrant ``Lock``).
    """
    with _ACTION_LOCK:
        win = _find_window(window_id)
        act, _ = _validate_action(win, action)
        review = _review_state(win)

        # A record is blocked at most once: a BLOCK never removes the activity, so
        # re-blocking an already BLOCKED record is rejected as a duplicate.
        if act == "BLOCK" and str(review.get("list_status") or "").upper() == "BLOCKED":
            raise MonitoringError(
                f"window {win.get('window_id')} is already BLOCKED; duplicate blocking is not allowed"
            )

        if act == "VERIFY":
            fresh = _verify_window(win)
            payload = _action_payload(
                win=win,
                action="VERIFY",
                status_value="verified",
                message="Verification re-analysis complete - updated behaviour report below.",
                notice=(
                    "Verification re-analyses the stored controlled evidence only: no model, "
                    "scaler, baseline or dataset was modified."
                ),
                analysis=fresh,
                review=review,
            )
            # Audit trail: exactly one record per successful verification.
            # verify_action() aliases this path, so the alias writes no extra record.
            _record_decision(payload)
            result = payload
        else:
            result = _apply_non_verify_action(win, act, review)
    persist_runtime_state()
    return result


def _apply_non_verify_action(
    win: Dict[str, Any], act: str, review: Dict[str, Any]
) -> Dict[str, Any]:
    """Record ALLOW/BLOCK review state and return the action payload."""
    review["user_action"] = act
    review["status"] = "user-approved" if act == "ALLOW" else "blocked"
    review["decision_state"] = "USER_ALLOWED" if act == "ALLOW" else "USER_BLOCKED"
    # Both decisions are recorded in place: the record stays in the active list.
    review["list_status"] = "ALLOWED" if act == "ALLOW" else "BLOCKED"
    review.setdefault("timestamps", {})["action_at"] = time.time()
    win["user_decision"] = act
    win["user_decision_status"] = review["status"]
    win["user_approved"] = act == "ALLOW"
    win["blocked_by_user"] = act == "BLOCK"

    if act == "ALLOW":
        message = "Activity allowed successfully."
        notice = (
            "Application-level approval recorded for this window and monitoring continues. "
            "No model or behaviour baseline was modified."
        )
    else:  # BLOCK
        message = "Activity blocked. The record remains in the active monitoring list."
        notice = (
            "Application-level security enforcement decision recorded for this window; "
            "the record stays in ACTIVE MONITORING marked BLOCKED. No OS firewall or "
            "network-level blocking was applied."
        )

    payload = _action_payload(
        win=win,
        action=act,
        status_value=review["status"],
        message=message,
        notice=notice,
        analysis=win,
        review=review,
    )
    # Audit trail: exactly one record per successful ALLOW/BLOCK decision.
    _record_decision(payload)
    return payload


def verify_action(window_id: Any, action: Any = "VERIFY") -> Dict[str, Any]:
    """Explicit verification entry point (POST /monitoring/verify)."""
    if not isinstance(action, str) or action.strip().upper() != "VERIFY":
        raise MonitoringError(
            "the verify endpoint only accepts action=VERIFY; "
            "use POST /monitoring/action for ALLOW or BLOCK"
        )
    return apply_action(window_id, "VERIFY")


# ---------------------------------------------------------------------------
# Incident timeline (read-only): windows + behaviour alerts, oldest first
# ---------------------------------------------------------------------------

# Bounded response so the endpoint stays cheap for the dashboard poll loop.
TIMELINE_DEFAULT_LIMIT = 200
TIMELINE_MAX_LIMIT = 1000


def _timeline_window_entry(win: Dict[str, Any]) -> Dict[str, Any]:
    """One timeline entry for a stored monitoring window.

    Reads the window's own evidence plus any user review already attached; it
    never calls ``_review_state()`` so reading the timeline cannot create or
    mutate stored review state.
    """
    review = win.get("user_review")
    if not isinstance(review, dict):
        review = {}
    # Prefer the verified risk when a single verification re-analysis ran.
    verification_risk = review.get("verification_risk")
    risk_category = verification_risk or win.get("risk_category")
    risk_score = (
        review.get("verification_risk_score")
        if verification_risk
        else win.get("refined_risk_score")
    )
    return {
        "entry_type": "WINDOW",
        "timestamp": _f(win.get("timestamp")),
        "window_id": str(win.get("window_id") or ""),
        "alert_id": None,
        "scenario": win.get("source_scenario"),
        "activity_id": win.get("activity_id"),
        "severity": str(risk_category).upper() if risk_category else None,
        "risk_score": _f(risk_score),
        "detection_status": str(win.get("detection_status") or "UNKNOWN"),
        "user_action": review.get("user_action"),
        "list_status": str(review.get("list_status") or "ACTIVE").upper(),
    }


def _timeline_alert_entry(alert: Dict[str, Any]) -> Dict[str, Any]:
    """One timeline entry for a post-ALLOW behaviour-change alert."""
    current = alert.get("current")
    if not isinstance(current, dict):
        current = {}
    severity = alert.get("severity") or current.get("risk_category") or "UNKNOWN"
    return {
        "entry_type": "ALERT",
        "timestamp": _f(alert.get("created_at")),
        "window_id": str(alert.get("window_id") or ""),
        "alert_id": str(alert.get("alert_id") or ""),
        "scenario": None,
        "activity_id": alert.get("activity_id"),
        "severity": str(severity).upper(),
        "risk_score": _f(current.get("risk_score")),
        "detection_status": str(alert.get("detection_status") or "UNKNOWN"),
        "user_action": None,
        "list_status": "ACTIVE" if alert.get("active") else "RESOLVED",
    }


def incident_timeline(limit: Any = TIMELINE_DEFAULT_LIMIT) -> Dict[str, Any]:
    """Read-only chronological merge of monitoring windows + behaviour alerts.

    Reuses the existing in-memory accessors (``events()`` and ``alerts()``),
    merges both sources into one oldest-first list and returns at most ``limit``
    of the most recent entries. It never re-runs inference, never imports or
    loads any ML artifact and never mutates a stored record. Raw telemetry
    events are deliberately excluded because their timestamps use a fixed
    synthetic epoch rather than real wall-clock time.
    """
    try:
        bounded = int(limit)
    except (TypeError, ValueError):
        bounded = TIMELINE_DEFAULT_LIMIT
    if bounded <= 0:
        bounded = TIMELINE_DEFAULT_LIMIT
    bounded = min(bounded, TIMELINE_MAX_LIMIT)

    entries = [_timeline_window_entry(win) for win in events()]
    entries += [_timeline_alert_entry(alert) for alert in alerts()]
    # Oldest first. ``sorted`` is stable, so at identical timestamps the window
    # entries (added first) keep precedence over the alert entries.
    entries.sort(key=lambda entry: entry.get("timestamp") or 0.0)

    truncated = len(entries) > bounded
    if truncated:
        # Keep the most recent ``bounded`` entries and drop the oldest.
        entries = entries[-bounded:]
    return {
        "entries": entries,
        "count": len(entries),
        "truncated": truncated,
        "limit": bounded,
    }
