"""Shared pytest fixtures.

Test isolation for the Task A user-decision audit journal (review finding I2).

Any test that reaches ``monitoring_service.apply_action`` or
``monitoring_service.verify_action`` triggers a journal append. Without this
fixture those appends would land in the real audit file
``data/processed/user_decisions.jsonl``, polluting the production audit trail
with synthetic decisions. The fixture below points the journal at a fresh
per-test temporary file instead, for every test under ``tests/``.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from backend.app.services import (
    behaviour_service,
    decision_journal,
    learning_service,
    runtime_state_store,
    threat_service,
)
from ml.behaviour import baseline as baseline_module
from ml.threat_intelligence import knowledge_base as tkb_module


# Approved active diverse baseline and the original zero-variance backup.
# Neither file may change during any test under tests/.
REAL_BEHAVIOUR_BASELINE_PATH = Path("data/models/behaviour_baseline.json")
BACKUP_BEHAVIOUR_BASELINE_PATH = Path(
    "data/models/behaviour_baseline.zero_variance.bak.json"
)
# Approved SHA-256 of the active 48-sample diverse_normal_v1 baseline.
APPROVED_BEHAVIOUR_BASELINE_SHA256 = (
    "4c71cfc7d5eb93cf6a3a527896f86e29fedd263a5dfcb255f5dc4c377ea92e10"
)
# SHA-256 of the original zero-variance baseline (must never change).
ORIGINAL_BEHAVIOUR_BASELINE_SHA256 = (
    "3b2adff6bb8682a8d79e3333894ec5d5df86db639d70327fb9cc37d78b4a9829"
)


def _baseline_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _assert_behaviour_baselines_unchanged() -> None:
    assert REAL_BEHAVIOUR_BASELINE_PATH.exists(), (
        "Active behaviour_baseline.json is missing"
    )
    actual = _baseline_sha256(REAL_BEHAVIOUR_BASELINE_PATH)
    assert actual == APPROVED_BEHAVIOUR_BASELINE_SHA256, (
        "REAL behaviour_baseline.json changed during tests: "
        f"expected {APPROVED_BEHAVIOUR_BASELINE_SHA256}, got {actual}"
    )
    assert BACKUP_BEHAVIOUR_BASELINE_PATH.exists(), (
        "Zero-variance behaviour baseline backup is missing"
    )
    backup = _baseline_sha256(BACKUP_BEHAVIOUR_BASELINE_PATH)
    assert backup == ORIGINAL_BEHAVIOUR_BASELINE_SHA256, (
        "Original behaviour baseline backup changed: "
        f"expected {ORIGINAL_BEHAVIOUR_BASELINE_SHA256}, got {backup}"
    )


@pytest.fixture(autouse=True)
def isolate_behaviour_baseline(tmp_path, monkeypatch):
    """Keep every test away from the real behaviour baseline file.

    Redirects the behaviour service and baseline module default paths to a
    temporary file, resets the process-global ``_scorer`` cache before and
    after the test, and checks the real baseline and backup hashes on both
    sides (even when the test fails).
    """
    _assert_behaviour_baselines_unchanged()

    tmp_baseline = tmp_path / "behaviour_baseline.json"
    monkeypatch.setattr(
        behaviour_service, "DEFAULT_BASELINE_PATH", tmp_baseline
    )
    monkeypatch.setattr(
        baseline_module, "DEFAULT_BASELINE_PATH", tmp_baseline
    )

    # Reset the shared cache directly (not via monkeypatch): its teardown
    # must never restore a stale scorer. Set to None before and after.
    behaviour_service._scorer = None
    try:
        yield tmp_baseline
    finally:
        behaviour_service._scorer = None
        try:
            tmp_baseline.unlink()
        except FileNotFoundError:
            pass
        _assert_behaviour_baselines_unchanged()


@pytest.fixture(autouse=True)
def isolate_decision_journal(tmp_path, monkeypatch):
    """Redirect ``decision_journal.journal_path`` to a per-test temp file.

    Restoration uses ``monkeypatch`` deliberately:

    * pytest finalizes ``monkeypatch`` on every test outcome, including test
      failure and error, so the production path is always put back;
    * a test that patches ``decision_journal.journal_path`` itself shares the
      same function-scoped ``monkeypatch`` instance, and ``undo()`` runs
      LIFO - its patch is reverted first, then this fixture's, ending on the
      real default. (A ``try/finally`` restore here would run *before*
      ``monkeypatch.undo()`` and could leave a stale temp path behind.)

    Tests that pass an explicit ``path=`` to ``append_decision`` bypass
    ``journal_path`` entirely and are unaffected, as are lazily-importing
    tests: ``monitoring_service`` resolves ``decision_journal.journal_path``
    at call time.

    Yields the temporary journal file path for tests that want to read it.
    """
    journal_file = tmp_path / "user_decisions.jsonl"
    monkeypatch.setattr(decision_journal, "journal_path", journal_file)
    yield journal_file


@pytest.fixture(autouse=True)
def isolate_runtime_state(tmp_path, monkeypatch):
    """Keep every test away from the production runtime snapshot file.

    Redirects ``runtime_state_store.state_path`` to a per-test temporary file
    and resets the in-memory recovery status. No test can write the production
    ``data/processed/runtime_state.json`` through the default path.
    """
    state_file = tmp_path / "runtime_state.json"
    monkeypatch.setattr(runtime_state_store, "state_path", state_file)
    runtime_state_store.reset_recovery_status()
    yield state_file


@pytest.fixture(autouse=True)
def isolate_learning_storage(tmp_path, monkeypatch):
    """Keep every test away from production controlled-learning files.

    Redirects ``learning_service.learning_dir`` to a per-test temporary
    directory so no test can write into the production
    ``data/processed/verified_threat_candidates/`` folder.
    """
    learning_path = tmp_path / "verified_threat_candidates"
    monkeypatch.setattr(learning_service, "learning_dir", learning_path)
    yield learning_path


@pytest.fixture(autouse=True)
def isolate_threat_knowledge_base(tmp_path, monkeypatch):
    """Keep every test away from the production TKB JSON file.

    Redirects the module default path to a per-test temporary file, resets the
    shared ``threat_service`` instance before and after the test, and removes
    the temporary TKB file on teardown. ``monkeypatch`` restores the production
    default path for normal application use after each test.
    """
    tkb_file = tmp_path / "threat_knowledge_base.json"
    monkeypatch.setattr(tkb_module, "DEFAULT_TKB_PATH", tkb_file)
    threat_service._reset_kb_for_tests(None)
    try:
        yield tkb_file
    finally:
        threat_service._reset_kb_for_tests(None)
        try:
            tkb_file.unlink()
        except FileNotFoundError:
            pass
