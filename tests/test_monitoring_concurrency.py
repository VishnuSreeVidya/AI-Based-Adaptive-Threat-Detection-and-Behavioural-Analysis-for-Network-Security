"""Step 6 concurrency tests for the monitoring decision workflow.

These tests exercise the shared mutable state of the monitoring/decision layer
under real threads:

  * manual window production is serialised by ``monitoring_service._PROCESS_LOCK``
    (two windows are never analysed at the same time);
  * concurrent duplicate actions on one window (BLOCK / VERIFY) must resolve to a
    single accepted action, one consistent review state and one complete audit
    record per accepted action;
  * concurrent tracker observations for one activity cannot create duplicate
    active alerts;
  * the audit-journal leaf lock and the process lock do not deadlock when used
    from many threads.

Determinism / liveness: every thread is a daemon and every join is bounded, so a
regression cannot hang the test session. No server, background monitor, ML
inference or network is used: window analysis is stubbed through
``monitoring_service.analyze_window`` exactly as the fast workflow tests do.

CONCURRENCY FIX
---------------
``monitoring_service.apply_action`` now holds a dedicated ``_ACTION_LOCK`` across
the whole decision (window lookup, validation, duplicate-action checks,
review-state mutation, verification analysis and audit write). The "block at most
once" rule and the ``MAX_VERIFICATIONS`` rule are therefore check-then-act under a
lock, so two concurrent duplicate actions for one window can no longer both pass
their guard. The duplicate-action probes below assert the resulting exactly-once
contract deterministically; they use a start gate *before* calling
``apply_action`` and never a barrier inside ``analyze_window`` (which would starve
once the two calls are serialised).

Written for Step 6.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Callable, Dict, List

import pytest

from monitoring.errors import MonitoringError
from monitoring.state import MonitorState
from backend.app.services import activity_tracking_service as ats
from backend.app.services import decision_journal
from backend.app.services import monitoring_service as ms

DECISIONS = {"LOW": "ALLOW", "MEDIUM": "ALERT/VERIFY/RESTRICT", "HIGH": "BLOCK"}

_JOIN_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _analysis(
    risk_category: str,
    score: float,
    *,
    detection_status: str = "UNKNOWN",
    decision: str | None = None,
    behaviour_deviation_score: float = 30.0,
    behaviour_features: Dict[str, float] | None = None,
) -> Dict[str, Any]:
    features = dict(
        behaviour_features
        if behaviour_features is not None
        else {"connection_count": 12.0, "data_volume": 4096.0}
    )
    return {
        "malicious_probability": 0.42 if risk_category == "MEDIUM" else 0.05,
        "classification": "BENIGN",
        "anomaly_score": 0.24,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": risk_category,
        "missing_feature_count": 0,
        "behaviour_deviation_score": behaviour_deviation_score,
        "behaviour_category": risk_category,
        "behaviour_top_contributors": [],
        "behaviour_features": features,
        "behaviour_feature_deviations": {},
        "behavioural_adjustment": 6.9,
        "refined_risk_score": score,
        "risk_category": risk_category,
        "decision": decision or DECISIONS[risk_category],
        "reasons": ["behaviour deviation above the normal baseline"],
        "decision_trace": {"risk_category": risk_category, "refined_risk_score": score},
        "detection_status": detection_status,
        "feature_availability": {"total": 41},
    }


def _benign_analysis() -> Dict[str, Any]:
    return _analysis("LOW", 21.2, detection_status="NORMAL")


def _seed(category: str, window_id: str, score: float, **kwargs: Any) -> Dict[str, Any]:
    analysis = _analysis(category, score, **kwargs)
    win: Dict[str, Any] = {
        "timestamp": time.time(),
        "window_id": window_id,
        "monitoring_state": "RUNNING",
        "source_scenario": "TEST",
        "features": {},
        "top_contributors": [],
    }
    win.update(analysis)
    ms.MON.results.append(win)
    ms.remember_payload(
        {"window_id": window_id, "timestamp": win["timestamp"], "features": {}, "events": []}
    )
    return win


def _find_win(window_id: str) -> Dict[str, Any]:
    return next(w for w in ms.MON.results if w.get("window_id") == window_id)


def _read_records(path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _run(targets: List[Callable[[], None]], timeout: float = _JOIN_TIMEOUT) -> List[threading.Thread]:
    """Start every target thread and join with a bound; return still-alive ones."""
    threads = [threading.Thread(target=target, daemon=True) for target in targets]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=timeout)
    return [thread for thread in threads if thread.is_alive()]


@pytest.fixture
def clean_monitoring_state():
    """Snapshot/restore the shared monitoring + tracking state around a test."""
    saved_state = ms.MON.state
    saved_source = ms.MON.source
    saved_results = list(ms.MON.results)
    saved_payloads = dict(ms._WINDOW_PAYLOADS)
    ms.tracking_reset()
    try:
        yield ms
    finally:
        ms.MON.state = saved_state
        ms.MON.source = saved_source
        ms.MON.results[:] = saved_results
        ms._WINDOW_PAYLOADS.clear()
        ms._WINDOW_PAYLOADS.update(saved_payloads)
        ms.tracking_reset()


# ---------------------------------------------------------------------------
# 1. _PROCESS_LOCK serialises window analysis
# ---------------------------------------------------------------------------


def test_process_window_is_serialized_by_the_process_lock(clean_monitoring_state, monkeypatch):
    guard = threading.Lock()
    tracker = {"inflight": 0, "max": 0}

    def analyzer(payload: Dict[str, Any]) -> Dict[str, Any]:
        with guard:
            tracker["inflight"] += 1
            tracker["max"] = max(tracker["max"], tracker["inflight"])
        try:
            time.sleep(0.05)  # widen the window so any overlap is observable
            return _benign_analysis()
        finally:
            with guard:
                tracker["inflight"] -= 1

    monkeypatch.setattr(ms, "analyze_window", analyzer)
    ms.MON.state = MonitorState.RUNNING

    produced: List[Dict[str, Any]] = []
    out_lock = threading.Lock()

    def worker() -> None:
        win = ms.process_window("NORMAL")
        with out_lock:
            produced.append(win)

    alive = _run([worker] * 6, timeout=60.0)
    assert alive == [], "window-production threads did not finish within the bounded timeout"
    assert tracker["max"] == 1, "two windows were analysed concurrently (process lock broken)"
    assert len(produced) == 6
    assert len({w["window_id"] for w in produced}) == 6
    assert all("analysis_error" not in w for w in produced)


# ---------------------------------------------------------------------------
# 2. Concurrent duplicate actions on one window
# ---------------------------------------------------------------------------


def test_concurrent_duplicate_block_is_recorded_exactly_once(
    clean_monitoring_state, isolate_decision_journal
):
    _seed("HIGH", "cc-block", 91.3)

    workers = 8
    start_gate = threading.Barrier(workers, timeout=10)
    out_lock = threading.Lock()
    successes: List[Dict[str, Any]] = []
    errors: List[BaseException] = []

    def worker() -> None:
        try:
            # Start gate: all workers call apply_action at (approximately) the
            # same instant; _ACTION_LOCK then serialises the whole decision.
            start_gate.wait()
            payload = ms.apply_action("cc-block", "BLOCK")
        except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
            with out_lock:
                errors.append(exc)
        else:
            with out_lock:
                successes.append(payload)

    alive = _run([worker] * workers, timeout=60.0)
    assert alive == [], "duplicate-action threads did not finish within the bounded timeout"

    # Contract: a record is blocked exactly once -> one accepted action, one line.
    records = _read_records(isolate_decision_journal)
    assert len(successes) == 1
    assert len(errors) == workers - 1
    assert all(isinstance(exc, MonitoringError) for exc in errors)
    assert any("already BLOCKED" in str(exc) for exc in errors)
    assert len(records) == 1
    assert records[0]["action"] == "BLOCK"
    assert records[0]["window_id"] == "cc-block"
    assert set(records[0]) == set(decision_journal.AUDIT_FIELDS)

    # Review state is a single, coherent BLOCK.
    win = _find_win("cc-block")
    review = win["user_review"]
    assert review["list_status"] == "BLOCKED"
    assert review["user_action"] == "BLOCK"
    assert review["decision_state"] == "USER_BLOCKED"
    assert win["blocked_by_user"] is True


def test_concurrent_duplicate_verify_runs_the_analysis_once(
    clean_monitoring_state, isolate_decision_journal, monkeypatch
):
    _seed("MEDIUM", "cc-verify", 56.9)

    workers = 2
    start_gate = threading.Barrier(workers, timeout=10)
    analysis_calls: List[str] = []

    def analyzer(payload: Dict[str, Any]) -> Dict[str, Any]:
        # Plain, fast stub. The action lock serialises the two VERIFY calls, so
        # this is expected to run exactly once for the window.
        analysis_calls.append(str(payload.get("window_id")))
        return _analysis("MEDIUM", 56.9, detection_status="SUSPICIOUS")

    monkeypatch.setattr(ms, "analyze_window", analyzer)

    out_lock = threading.Lock()
    successes: List[Dict[str, Any]] = []
    errors: List[BaseException] = []

    def worker() -> None:
        try:
            # Start gate before apply_action (never inside analyze_window, which
            # would deadlock once the calls are serialised by _ACTION_LOCK).
            start_gate.wait()
            payload = ms.apply_action("cc-verify", "VERIFY")
        except BaseException as exc:  # noqa: BLE001
            with out_lock:
                errors.append(exc)
        else:
            with out_lock:
                successes.append(payload)

    alive = _run([worker] * workers, timeout=60.0)
    assert alive == [], "verification threads did not finish within the bounded timeout"

    # Contract: the single verification runs at most once -> one analysis, one line.
    assert len(successes) == 1
    assert len(errors) == workers - 1
    assert all(isinstance(exc, MonitoringError) for exc in errors)
    assert any("already been verified" in str(exc) for exc in errors)
    assert analysis_calls == ["cc-verify"]

    records = _read_records(isolate_decision_journal)
    assert len(records) == 1
    assert records[0]["action"] == "VERIFY"
    assert records[0]["window_id"] == "cc-verify"
    assert set(records[0]) == set(decision_journal.AUDIT_FIELDS)

    report = ms.review_report("cc-verify")
    assert report["verification_count"] == 1
    assert report["list_status"] == "VERIFIED"
    assert report["user_action"] == "VERIFY"


def test_concurrent_mixed_actions_leave_a_coherent_final_state(
    clean_monitoring_state, isolate_decision_journal
):
    # A MEDIUM window permits ALLOW, VERIFY and BLOCK, so a concurrent ALLOW/BLOCK
    # pair is fully grounded in the sequential action contract: both are accepted
    # in either order, and (because apply_action is now atomic) the winner leaves
    # exactly one coherent end state rather than a partial mixture of the two.
    _seed("MEDIUM", "cc-mixed", 56.9)

    start_gate = threading.Barrier(2, timeout=10)
    out_lock = threading.Lock()
    successes: List[Dict[str, Any]] = []
    errors: List[BaseException] = []

    def worker(action: str) -> None:
        try:
            start_gate.wait()
            payload = ms.apply_action("cc-mixed", action)
        except BaseException as exc:  # noqa: BLE001
            with out_lock:
                errors.append(exc)
        else:
            with out_lock:
                successes.append(payload)

    alive = _run([lambda: worker("ALLOW"), lambda: worker("BLOCK")], timeout=60.0)
    assert alive == [], "mixed-action threads did not finish within the bounded timeout"

    # Both ALLOW and BLOCK are permitted for a MEDIUM window -> both succeed.
    assert errors == []
    assert len(successes) == 2

    # The final review state must be one of the two coherent sequential outcomes.
    win = _find_win("cc-mixed")
    review = win["user_review"]
    end_state = (review["user_action"], review["list_status"], review["decision_state"])
    assert end_state in {
        ("ALLOW", "ALLOWED", "USER_ALLOWED"),
        ("BLOCK", "BLOCKED", "USER_BLOCKED"),
    }
    assert win["user_decision"] == review["user_action"]
    assert win["user_approved"] == (review["user_action"] == "ALLOW")
    assert win["blocked_by_user"] == (review["user_action"] == "BLOCK")

    # Exactly one complete audit record per accepted action.
    records = _read_records(isolate_decision_journal)
    assert len(records) == 2
    assert {rec["action"] for rec in records} == {"ALLOW", "BLOCK"}
    for rec in records:
        assert rec["window_id"] == "cc-mixed"
        assert set(rec) == set(decision_journal.AUDIT_FIELDS)


# ---------------------------------------------------------------------------
# 3. Concurrent tracker observations cannot duplicate alerts
# ---------------------------------------------------------------------------


def test_concurrent_tracker_observations_raise_a_single_active_alert(clean_monitoring_state):
    # Seed the activity's ALLOWED baseline, then race the escalating observation.
    ats.observe(
        {"activity_id": "ACT-CC", "window_id": "cc-0", "timestamp": 1.0},
        _benign_analysis(),
    )

    out_lock = threading.Lock()
    created: List[bool] = []

    def worker(i: int) -> None:
        result = ats.observe(
            {"activity_id": "ACT-CC", "window_id": f"cc-{i}", "timestamp": 2.0 + i},
            _analysis(
                "MEDIUM",
                56.9,
                detection_status="SUSPICIOUS",
                decision="ALERT/VERIFY/RESTRICT",
                behaviour_deviation_score=60.0,
                behaviour_features={"connection_count": 30.0},
            ),
        )
        with out_lock:
            created.append(bool(result and result["alert_created"]))

    alive = _run([lambda i=i: worker(i) for i in range(8)])
    assert alive == []
    assert len(created) == 8

    # observe() is guarded by an RLock, so exactly one incident is opened and all
    # later identical observations are deduplicated into it.
    assert sum(created) == 1
    active = [a for a in ats.alerts() if a["active"]]
    assert len(active) == 1
    assert active[0]["activity_id"] == "ACT-CC"
    assert active[0]["detection_status"] != "KNOWN ATTACK"
    assert active[0]["threat_verdict"] == "SUSPICIOUS_UNVERIFIED"


# ---------------------------------------------------------------------------
# 4. Concurrent actions on distinct windows produce complete audit records
# ---------------------------------------------------------------------------


def test_concurrent_allow_actions_write_complete_audit_records(
    clean_monitoring_state, isolate_decision_journal
):
    window_ids = [f"cc-allow-{i}" for i in range(8)]
    for window_id in window_ids:
        _seed("MEDIUM", window_id, 56.9)

    out_lock = threading.Lock()
    payloads: List[Dict[str, Any]] = []
    errors: List[BaseException] = []

    def worker(window_id: str) -> None:
        try:
            payload = ms.apply_action(window_id, "ALLOW")
        except BaseException as exc:  # noqa: BLE001
            with out_lock:
                errors.append(exc)
        else:
            with out_lock:
                payloads.append(payload)

    alive = _run([lambda wid=wid: worker(wid) for wid in window_ids])
    assert alive == []
    assert errors == []
    assert len(payloads) == len(window_ids)

    records = _read_records(isolate_decision_journal)
    assert len(records) == len(window_ids)
    assert {rec["window_id"] for rec in records} == set(window_ids)
    for rec in records:
        assert set(rec) == set(decision_journal.AUDIT_FIELDS)
        assert rec["action"] == "ALLOW"
        assert rec["decision_state"] == "USER_ALLOWED"
        assert rec["risk_level"] == "MEDIUM"


# ---------------------------------------------------------------------------
# 5. The process lock and the journal leaf lock do not deadlock
# ---------------------------------------------------------------------------


def test_process_and_journal_locks_do_not_deadlock(
    clean_monitoring_state, isolate_decision_journal, monkeypatch
):
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _benign_analysis())
    ms.MON.state = MonitorState.RUNNING

    out_lock = threading.Lock()
    errors: List[BaseException] = []

    def process_worker() -> None:
        try:
            ms.process_window("NORMAL")
        except BaseException as exc:  # noqa: BLE001
            with out_lock:
                errors.append(exc)

    def journal_worker(i: int) -> None:
        try:
            decision_journal.append_decision(
                {
                    "window_id": f"cc-dj-{i}",
                    "action": "ALLOW",
                    "risk_level": "MEDIUM",
                    "decision_state": "USER_ALLOWED",
                    "verification_count": 0,
                }
            )
        except BaseException as exc:  # noqa: BLE001
            with out_lock:
                errors.append(exc)

    targets = [process_worker] * 4 + [lambda i=i: journal_worker(i) for i in range(4)]
    alive = _run(targets, timeout=60.0)
    assert alive == [], "lock-order probe did not finish (possible deadlock)"
    assert errors == []
    assert len(_read_records(isolate_decision_journal)) == 4
