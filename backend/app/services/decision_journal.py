"""Append-only audit journal for user review decisions (Task A).

One JSON object per successful ALLOW / BLOCK / VERIFY action, written to
``data/processed/user_decisions.jsonl``.

AUDIT TRAIL ONLY: records are never read back into active monitoring windows.
No restore/rehydration is implemented (and none is intended in this version).

Deliberately persisted fields are the small, non-sensitive audit fields only
(see ``AUDIT_FIELDS``). Raw telemetry, feature vectors, full window payloads,
analysis objects, secrets, tokens and environment values are never written.

Writes are best-effort: a failure is reported through the standard logging
configuration and returns ``False``. The journal never raises, so it can never
change the outcome of the review action that triggered it.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger(__name__)

__all__ = ["DEFAULT_JOURNAL_PATH", "AUDIT_FIELDS", "journal_path", "append_decision"]

DEFAULT_JOURNAL_PATH = Path("data/processed/user_decisions.jsonl")

# Leaf lock: held only around the file write itself, never while another lock
# is held, so it cannot deadlock against monitoring_service._PROCESS_LOCK.
_write_lock = threading.Lock()

# Production default. Tests (and only tests) redirect this module attribute;
# monitoring_service reaches the journal through this name.
journal_path: Path = DEFAULT_JOURNAL_PATH


def _audit_record(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Whitelist the audit fields; everything else in ``payload`` is dropped.

    The payload passed in by the caller deliberately carries the whole action
    response (including its ``analysis`` object); only these scalar fields are
    ever serialised to disk.
    """
    return {
        "window_id": str(payload.get("window_id") or ""),
        "action": str(payload.get("action") or ""),
        "risk_level": str(payload.get("risk_level") or "UNKNOWN"),
        "decision_state": str(payload.get("decision_state") or "UNKNOWN"),
        "verification_count": int(payload.get("verification_count") or 0),
        "timestamp": time.time(),
    }


# Derived from the canonical record so the two can never drift apart.
AUDIT_FIELDS: Tuple[str, ...] = tuple(_audit_record({}))


def append_decision(payload: Dict[str, Any], path: Optional[Path] = None) -> bool:
    """Append one audit record to the journal.

    Returns ``True`` when the record was written and ``False`` otherwise.
    Never raises: serialization and I/O failures are logged as a concise
    warning instead.
    """
    target = Path(path) if path is not None else journal_path
    try:
        line = json.dumps(_audit_record(payload), allow_nan=False, sort_keys=True)
    except Exception as exc:
        logger.warning(
            "user decision audit record could not be serialized (%s); "
            "action outcome unchanged",
            type(exc).__name__,
        )
        return False
    try:
        with _write_lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            # Single-line append: no rewrite of existing records, so a partially
            # written file (if the process dies mid-write) loses at most one line.
            with open(target, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return True
    except Exception as exc:
        logger.warning(
            "user decision audit write to %s failed (%s); action outcome unchanged",
            target,
            type(exc).__name__,
        )
        return False
