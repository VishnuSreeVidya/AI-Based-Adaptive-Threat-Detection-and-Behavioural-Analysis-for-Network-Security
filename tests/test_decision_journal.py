"""Focused tests for the user-review decision audit journal (Task A).

Coverage requested by Task A:
  * audit record format (whitelisted fields only, no telemetry/payload data);
  * one journal record per successful ALLOW / BLOCK / VERIFY action;
  * persistence failures never change the action outcome or crash;
  * concurrent appends produce exactly one complete line each.

These tests are written but NOT executed by the implementation step.

The pure-journal tests import only ``backend.app.services.decision_journal``,
so they never touch the ML-backed service. The three integration tests import
``monitoring_service`` lazily inside the test body and stub
``monitoring_service.analyze_window`` the same way the existing workflow tests
do, so no model or artifact is required.
"""

from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List

import pytest

from backend.app.services import decision_journal
from backend.app.services.decision_journal import append_decision

# Deliberately carries forbidden extras: none of it may ever reach disk.
BASE_PAYLOAD: Dict[str, Any] = {
    "window_id": "wj-1",
    "action": "ALLOW",
    "risk_level": "MEDIUM",
    "decision_state": "USER_ALLOWED",
    "verification_count": 0,
    "features": {"connection_count": 12.0},
    "events": [{"raw": "telemetry"}],
    "analysis": {"reasons": ["suspicious"]},
}


def _read_records(path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _ms():
    """Import the service lazily (it transitively pulls in the pipeline)."""
    from backend.app.services import monitoring_service as ms

    return ms


def _analysis(risk_category: str, score: float) -> Dict[str, Any]:
    """Sparse analysis dict; every consumer reads through ``.get`` defaults."""
    return {
        "malicious_probability": 0.42,
        "classification": "BENIGN",
        "anomaly_score": 0.24,
        "initial_risk_score": score - 5.0,
        "initial_risk_category": risk_category,
        "behaviour_deviation_score": 30.0,
        "behaviour_category": risk_category,
        "behaviour_top_contributors": [],
        "behaviour_features": {"connection_count": 12.0},
        "behaviour_feature_deviations": {},
        "behavioural_adjustment": 6.9,
        "refined_risk_score": score,
        "risk_category": risk_category,
        "decision": "BLOCK" if risk_category == "HIGH" else "ALERT/VERIFY/RESTRICT",
        "reasons": ["behaviour deviation above the normal baseline"],
        "decision_trace": {"risk_category": risk_category, "refined_risk_score": score},
        "detection_status": "UNKNOWN",
        "feature_availability": {"total": 41},
    }


def _seed(ms, category: str, window_id: str, score: float) -> Dict[str, Any]:
    win: Dict[str, Any] = {
        "timestamp": time.time(),
        "window_id": window_id,
        "monitoring_state": "RUNNING",
        "source_scenario": "TEST",
        "features": {},
        "top_contributors": [],
    }
    win.update(_analysis(category, score))
    ms.MON.results.append(win)
    ms.remember_payload(
        {"window_id": window_id, "timestamp": win["timestamp"], "features": {}, "events": []}
    )
    return win


def _cleanup(ms, window_id: str) -> None:
    ms.MON.results[:] = [
        r for r in ms.MON.results if r.get("window_id") != window_id
    ]
    ms._WINDOW_PAYLOADS.pop(window_id, None)


# --------------------------------------------------------------------------
# 1. Record format
# --------------------------------------------------------------------------


def test_record_format_contains_only_audit_fields(tmp_path):
    target = tmp_path / "nested" / "user_decisions.jsonl"
    assert append_decision(BASE_PAYLOAD, path=target) is True

    records = _read_records(target)
    assert len(records) == 1
    rec = records[0]

    assert set(rec) == set(decision_journal.AUDIT_FIELDS)
    assert set(rec) == {
        "window_id",
        "action",
        "risk_level",
        "decision_state",
        "verification_count",
        "timestamp",
    }
    # No raw telemetry, feature vectors, payloads or analysis objects.
    for forbidden in ("features", "events", "analysis", "payload", "decision_trace"):
        assert forbidden not in rec

    assert rec["window_id"] == "wj-1"
    assert rec["action"] == "ALLOW"
    assert rec["risk_level"] == "MEDIUM"
    assert rec["decision_state"] == "USER_ALLOWED"
    assert rec["verification_count"] == 0
    assert isinstance(rec["timestamp"], float)


def test_journal_exposes_no_restore_or_reader_api():
    """Audit trail only: no load/restore entry point may exist (Task A, item 6)."""
    forbidden_names = ("load", "restore", "read", "import_", "rehydrate")
    assert not [
        name
        for name in decision_journal.__all__
        if any(token in name for token in forbidden_names)
    ]


# --------------------------------------------------------------------------
# 2. Persistence failure handling (pure journal)
# --------------------------------------------------------------------------


def test_persistence_failure_returns_false_and_never_raises(tmp_path, caplog):
    # A directory where the journal file belongs: open(..., "a") must fail.
    blocker = tmp_path / "blocked"
    blocker.mkdir()

    with caplog.at_level("WARNING", logger=decision_journal.__name__):
        assert append_decision(BASE_PAYLOAD, path=blocker) is False

    assert any(record.levelname == "WARNING" for record in caplog.records)
    # A failed write must not create a partial/empty journal file elsewhere.
    assert not (tmp_path / "user_decisions.jsonl").exists()


def test_unserializable_record_returns_false(tmp_path, caplog):
    payload = dict(BASE_PAYLOAD)
    payload["verification_count"] = object()  # not JSON serializable

    with caplog.at_level("WARNING", logger=decision_journal.__name__):
        assert append_decision(payload, path=tmp_path / "j.jsonl") is False

    assert any(record.levelname == "WARNING" for record in caplog.records)


# --------------------------------------------------------------------------
# 3. Concurrent writes
# --------------------------------------------------------------------------


def test_concurrent_appends_write_one_complete_line_each(tmp_path):
    target = tmp_path / "user_decisions.jsonl"
    threads, per_thread, workers = 8, 25, 8

    def worker(worker_id: int) -> None:
        for seq in range(per_thread):
            append_decision(
                {**BASE_PAYLOAD, "window_id": f"w-{worker_id}-{seq}"}, path=target
            )

    pool = [
        threading.Thread(target=worker, args=(worker_id,))
        for worker_id in range(workers)
    ]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()

    records = _read_records(target)
    # Exactly one record per action, and every line independently well-formed.
    assert len(records) == workers * per_thread
    assert len({rec["window_id"] for rec in records}) == workers * per_thread
    for rec in records:
        assert set(rec) == set(decision_journal.AUDIT_FIELDS)


# --------------------------------------------------------------------------
# 4. Successful action recording (integration with monitoring_service)
# --------------------------------------------------------------------------


def test_successful_allow_is_journalled_once(tmp_path, monkeypatch):
    ms = _ms()
    target = tmp_path / "user_decisions.jsonl"
    monkeypatch.setattr(decision_journal, "journal_path", target)

    _seed(ms, "MEDIUM", "wj-allow", 56.9)
    try:
        payload = ms.apply_action("wj-allow", "ALLOW")
    finally:
        _cleanup(ms, "wj-allow")

    # Existing API response contract preserved.
    for key in (
        "window_id",
        "action",
        "risk_level",
        "decision_state",
        "verification_count",
        "analysis",
    ):
        assert key in payload, key
    assert payload["action"] == "ALLOW"
    assert payload["decision_state"] == "USER_ALLOWED"
    assert payload["list_status"] == "ALLOWED"
    assert payload["removed_from_active"] is False

    records = _read_records(target)
    assert len(records) == 1
    rec = records[0]
    assert rec["window_id"] == "wj-allow"
    assert rec["action"] == "ALLOW"
    assert rec["risk_level"] == payload["risk_level"]
    assert rec["decision_state"] == "USER_ALLOWED"
    assert rec["verification_count"] == 0


def test_successful_verify_via_alias_is_journalled_once(tmp_path, monkeypatch):
    ms = _ms()
    target = tmp_path / "user_decisions.jsonl"
    monkeypatch.setattr(decision_journal, "journal_path", target)
    # Isolate from ML artifacts, as the existing workflow tests do.
    monkeypatch.setattr(ms, "analyze_window", lambda payload: _analysis("MEDIUM", 56.9))

    _seed(ms, "MEDIUM", "wj-verify", 56.9)
    try:
        payload = ms.verify_action("wj-verify", "VERIFY")
    finally:
        _cleanup(ms, "wj-verify")

    assert payload["action"] == "VERIFY"
    assert payload["decision_state"] == "VERIFIED"
    assert payload["verification_count"] == 1

    records = _read_records(target)
    # The /monitoring/verify alias must not add a second record.
    assert len(records) == 1
    rec = records[0]
    assert rec["action"] == "VERIFY"
    assert rec["decision_state"] == "VERIFIED"
    assert rec["verification_count"] == 1


def test_successful_block_is_journalled_once_and_duplicates_add_nothing(
    tmp_path, monkeypatch
):
    from monitoring.errors import MonitoringError

    ms = _ms()
    target = tmp_path / "user_decisions.jsonl"
    monkeypatch.setattr(decision_journal, "journal_path", target)

    _seed(ms, "HIGH", "wj-block", 91.3)
    try:
        first = ms.apply_action("wj-block", "BLOCK")
        assert first["decision_state"] == "USER_BLOCKED"
        assert first["list_status"] == "BLOCKED"

        records = _read_records(target)
        assert len(records) == 1
        assert records[0]["action"] == "BLOCK"

        # Existing behaviour preserved: a second BLOCK is rejected...
        with pytest.raises(MonitoringError):
            ms.apply_action("wj-block", "BLOCK")
        # ...and rejected actions are not journalled.
        assert len(_read_records(target)) == 1
    finally:
        _cleanup(ms, "wj-block")


# --------------------------------------------------------------------------
# 5. Persistence failure must not change the action outcome
# --------------------------------------------------------------------------


def test_journal_failure_never_changes_action_outcome(tmp_path, monkeypatch, caplog):
    ms = _ms()
    blocker = tmp_path / "blocked"
    blocker.mkdir()
    monkeypatch.setattr(decision_journal, "journal_path", blocker)

    _seed(ms, "HIGH", "wj-fail", 91.3)
    with caplog.at_level("WARNING"):
        try:
            payload = ms.apply_action("wj-fail", "BLOCK")
        finally:
            _cleanup(ms, "wj-fail")

    # The decision itself still succeeds exactly as before Task A.
    assert payload["window_id"] == "wj-fail"
    assert payload["action"] == "BLOCK"
    assert payload["risk_level"] == "HIGH"
    assert payload["decision_state"] == "USER_BLOCKED"
    assert payload["list_status"] == "BLOCKED"
    assert payload["removed_from_active"] is False
    assert payload["monitoring_state"] in {"RUNNING", "PAUSED", "STOPPED"}
    assert any(record.levelname == "WARNING" for record in caplog.records)
