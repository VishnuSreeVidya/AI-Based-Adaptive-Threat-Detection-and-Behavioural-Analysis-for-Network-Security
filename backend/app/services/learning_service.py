"""Controlled feedback learning: human-approved verified threat patterns.

Only a TKB candidate whose current status is ``VERIFIED_THREAT`` can be
approved for learning. Approval never trains, retrains, replaces or activates
a model. It writes one immutable, versioned JSON extension file plus a
persisted provenance/index file under ``data/processed/verified_threat_candidates``
(configurable through ``learning_dir`` for tests).

The approved-pattern record contains only safe summaries. Candidate ``features``
are never copied because they are not assumed to be a complete training vector.
Every write is atomic (temporary file + fsync + os.replace).
"""

from __future__ import annotations

import copy
import json
import logging
import math
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ml.threat_intelligence.models import VerificationState

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_LEARNING_DIR",
    "INDEX_FILENAME",
    "SCHEMA_VERSION",
    "LearningError",
    "DuplicateLearningApprovalError",
    "learning_dir",
    "approve_for_learning",
    "get_learning_state",
]

DEFAULT_LEARNING_DIR = Path("data/processed/verified_threat_candidates")
INDEX_FILENAME = "learning_index.json"
SCHEMA_VERSION = 1

# Production default. Tests redirect this module attribute to a temp directory.
learning_dir: Path = DEFAULT_LEARNING_DIR

_lock = threading.Lock()

_ALLOWED_EVIDENCE_KEYS = (
    "window_id",
    "candidate_origin",
    "activity_id",
    "source_scenario",
    "monitoring_state",
    "detection_status",
    "classification",
    "decision",
    "risk_category",
    "reasons",
    "feature_availability",
    "missing_feature_count",
    "anomaly_explanation",
    "sandbox_verification",
)

_SANDBOX_EVIDENCE_KEYS = (
    "window_id",
    "candidate_id",
    "scenario",
    "behaviour_deviation_score",
    "category",
    "top_contributors",
    "feature_deviations",
    "timestamp",
    "evidence_type",
    "disclaimer",
)

_FORBIDDEN_KEYS = frozenset(
    {
        "payload",
        "raw_payload",
        "raw_payloads",
        "raw_events",
        "events",
        "features",
        "feature_vector",
        "feature_vectors",
        "raw_features",
        "training_vector",
        "secret",
        "secrets",
        "token",
        "password",
        "api_key",
        "authorization",
        "decision_trace",
        "behaviour_features",
        "behaviour_feature_deviations",
    }
)


class LearningError(RuntimeError):
    """Persistence or provenance error for controlled learning approval."""


class DuplicateLearningApprovalError(ValueError):
    """The candidate already has an approved learning record."""


def _clean_scalar(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        out = float(value)
        return out if math.isfinite(out) else None
    if isinstance(value, str):
        return value[:500]
    return None


def _sanitize(value: Any, depth: int = 0) -> Any:
    """Copy JSON-like data, dropping forbidden keys and bounding size."""
    if depth > 5:
        return None
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in list(value.items())[:40]:
            name = str(key)
            if name.lower() in _FORBIDDEN_KEYS:
                continue
            cleaned = _sanitize(item, depth + 1)
            if cleaned is not None:
                out[name] = cleaned
        return out
    if isinstance(value, (list, tuple)):
        rows: List[Any] = []
        for item in list(value)[:25]:
            cleaned = _sanitize(item, depth + 1)
            if cleaned is not None:
                rows.append(cleaned)
        return rows
    return _clean_scalar(value)


def _safe_evidence(evidence: Any) -> Dict[str, Any]:
    if not isinstance(evidence, dict):
        return {}
    out: Dict[str, Any] = {}
    for key in _ALLOWED_EVIDENCE_KEYS:
        if key not in evidence:
            continue
        raw = evidence.get(key)
        if key == "sandbox_verification":
            if not isinstance(raw, dict):
                continue
            sandbox = {}
            for skey in _SANDBOX_EVIDENCE_KEYS:
                if skey not in raw:
                    continue
                cleaned = _sanitize(raw.get(skey), 1)
                if cleaned is not None:
                    sandbox[skey] = cleaned
            if sandbox:
                out[key] = sandbox
            continue
        cleaned = _sanitize(raw, 1)
        if cleaned is not None:
            out[key] = cleaned
    return out


def _is_verified_candidate(candidate: Any) -> bool:
    status = getattr(candidate, "status", None)
    if isinstance(status, VerificationState):
        return status == VerificationState.VERIFIED_THREAT
    return str(status or "").strip().upper() == VerificationState.VERIFIED_THREAT.value


def _require_text(value: Any, field: str, max_len: int = 500) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{field} is required")
    if len(text) > max_len:
        raise ValueError(f"{field} is too long (max {max_len} characters)")
    return text


def _root() -> Path:
    return Path(learning_dir)


def _index_path() -> Path:
    return _root() / INDEX_FILENAME


def _extension_path(version: int) -> Path:
    return _root() / f"extension_v{int(version)}.json"


def _empty_index() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": None,
        "latest_version": 0,
        "retraining_performed": False,
        "approved_candidate_ids": [],
        "approvals": [],
    }


def _public_index(index: Dict[str, Any]) -> Dict[str, Any]:
    approvals = [
        copy.deepcopy(rec)
        for rec in (index.get("approvals") or [])
        if isinstance(rec, dict)
    ]
    return {
        "schema_version": int(index.get("schema_version") or SCHEMA_VERSION),
        "updated_at": index.get("updated_at"),
        "latest_version": int(index.get("latest_version") or 0),
        "retraining_performed": False,
        "approval_count": len(approvals),
        "approved_candidate_ids": list(index.get("approved_candidate_ids") or []),
        "approvals": approvals,
        "extension_files": [
            rec.get("extension_file")
            for rec in approvals
            if isinstance(rec.get("extension_file"), str)
        ],
    }


def _load_index() -> Dict[str, Any]:
    path = _index_path()
    if not path.exists():
        return _empty_index()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise LearningError(f"learning provenance index is malformed: {exc}") from exc
    if not isinstance(raw, dict):
        raise LearningError("learning provenance index must be a JSON object")
    approvals = raw.get("approvals")
    if not isinstance(approvals, list):
        raise LearningError("learning provenance index approvals must be a list")
    clean_approvals = [rec for rec in approvals if isinstance(rec, dict)]
    approved_ids = raw.get("approved_candidate_ids")
    if not isinstance(approved_ids, list):
        approved_ids = [
            rec.get("candidate_id")
            for rec in clean_approvals
            if isinstance(rec.get("candidate_id"), str)
        ]
    latest = raw.get("latest_version")
    try:
        latest_version = int(latest or 0)
    except (TypeError, ValueError):
        latest_version = 0
    max_version = max(
        [
            int(rec.get("extension_version") or 0)
            for rec in clean_approvals
            if isinstance(rec.get("extension_version"), int)
        ]
        or [0]
    )
    return {
        "schema_version": int(raw.get("schema_version") or SCHEMA_VERSION),
        "updated_at": raw.get("updated_at"),
        "latest_version": max(latest_version, max_version),
        "retraining_performed": False,
        "approved_candidate_ids": [str(cid) for cid in approved_ids],
        "approvals": clean_approvals,
    }


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> Path:
    """Write one JSON file atomically in the target directory."""
    try:
        text = json.dumps(data, indent=2, sort_keys=True, allow_nan=False)
    except Exception as exc:
        raise LearningError(f"learning record could not be serialized: {exc}") from exc
    tmp_name: Optional[str] = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
        return path
    except Exception as exc:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        if isinstance(exc, LearningError):
            raise
        raise LearningError(f"learning record write to {path} failed: {exc}") from exc


def _build_record(
    candidate: Any,
    actor: str,
    reason: str,
    version: int,
    approved_at: float,
) -> Dict[str, Any]:
    cid = str(candidate.candidate_id)
    source = str(getattr(candidate, "source", "") or "unknown")
    timestamp = getattr(candidate, "timestamp", None)
    try:
        timestamp_f = float(timestamp)
        if not math.isfinite(timestamp_f):
            timestamp_f = 0.0
    except (TypeError, ValueError):
        timestamp_f = 0.0
    risk_scores = _sanitize(dict(getattr(candidate, "risk_scores", {}) or {}))
    behaviour_scores = _sanitize(dict(getattr(candidate, "behaviour_scores", {}) or {}))
    evidence = _safe_evidence(getattr(candidate, "evidence", {}) or {})
    provenance = {
        "candidate_id": cid,
        "source": source,
        "source_timestamp": timestamp_f,
        "tkb_verification_status": VerificationState.VERIFIED_THREAT.value,
        "reviewer_actor": actor,
        "review_reason": reason,
        "approved_at": approved_at,
        "extension_version": version,
        "record_origin": "controlled_feedback_learning_approval",
        "training_vector_included": False,
        "retraining_performed": False,
    }
    return {
        "record_type": "approved_threat_pattern",
        "candidate_id": cid,
        "source": source,
        "timestamp": timestamp_f,
        "tkb_verification_status": VerificationState.VERIFIED_THREAT.value,
        "actor": actor,
        "reason": reason,
        "review": {
            "actor": actor,
            "reason": reason,
            "approved_at": approved_at,
        },
        "evidence": evidence,
        "risk_scores": risk_scores if isinstance(risk_scores, dict) else {},
        "behaviour_scores": (
            behaviour_scores if isinstance(behaviour_scores, dict) else {}
        ),
        "extension_version": version,
        "provenance": provenance,
    }


def approve_for_learning(
    candidate_id: Any,
    reason: Any,
    actor: Any,
) -> Dict[str, Any]:
    """Approve one VERIFIED_THREAT candidate and persist a versioned record."""
    from backend.app.services import threat_service

    cid = str(candidate_id or "").strip()
    if not cid:
        raise ValueError("candidate_id is required")
    clean_reason = _require_text(reason, "reason")
    clean_actor = _require_text(actor, "actor", max_len=120)

    with _lock:
        kb = threat_service.get_kb()
        candidate = kb.get_candidate(cid)
        if candidate is None:
            raise LookupError(f"candidate not found: {cid}")
        if not _is_verified_candidate(candidate):
            raise ValueError(
                "candidate must have TKB status VERIFIED_THREAT before "
                "approval for controlled learning"
            )

        index = _load_index()
        already = cid in set(index.get("approved_candidate_ids") or []) or any(
            isinstance(rec, dict) and rec.get("candidate_id") == cid
            for rec in (index.get("approvals") or [])
        )
        if already:
            raise DuplicateLearningApprovalError(
                f"candidate {cid} has already been approved for learning"
            )

        version = int(index.get("latest_version") or 0) + 1
        ext_path = _extension_path(version)
        if ext_path.exists():
            raise LearningError(
                f"learning extension version file already exists: {ext_path.name}"
            )
        index_path = _index_path()
        approved_at = time.time()
        record = _build_record(candidate, clean_actor, clean_reason, version, approved_at)
        extension_data = {
            "schema_version": SCHEMA_VERSION,
            "dataset_extension_version": version,
            "created_at": approved_at,
            "retraining_performed": False,
            "num_records": 1,
            "provenance": {
                "approved_candidate_ids": [cid],
                "reviewer_actor": clean_actor,
                "review_reason": clean_reason,
                "extension_version": version,
                "record_origin": "controlled_feedback_learning_approval",
            },
            "records": [record],
        }
        approval = {
            "candidate_id": cid,
            "extension_version": version,
            "actor": clean_actor,
            "reason": clean_reason,
            "approved_at": approved_at,
            "verification_status": VerificationState.VERIFIED_THREAT.value,
            "extension_file": ext_path.name,
        }
        new_approvals = list(index.get("approvals") or []) + [approval]
        new_index = {
            "schema_version": SCHEMA_VERSION,
            "updated_at": approved_at,
            "latest_version": version,
            "retraining_performed": False,
            "approved_candidate_ids": list(index.get("approved_candidate_ids") or [])
            + [cid],
            "approvals": new_approvals,
        }

        _atomic_write_json(ext_path, extension_data)
        try:
            _atomic_write_json(index_path, new_index)
        except Exception:
            # Roll back the newly written extension so the failed approval
            # leaves no partial history behind.
            try:
                ext_path.unlink()
            except OSError:
                pass
            raise

        public = _public_index(new_index)
        return {
            "approved": True,
            "candidate_id": cid,
            "extension_version": version,
            "extension_file": ext_path.name,
            "retraining_performed": False,
            "approval": copy.deepcopy(approval),
            "record": copy.deepcopy(record),
            "learning": public,
        }


def get_learning_state() -> Dict[str, Any]:
    """Return persisted extension version and approval/provenance history."""
    with _lock:
        index = _load_index()
    return _public_index(index)
