"""Atomic JSON snapshot for runtime monitoring state (Priority 1).

Persists the in-memory runtime state needed to recover after a backend
restart:

* analysed monitoring windows (including their user review state and any
  window-attached sandbox verification evidence),
* the stored controlled window payloads used by the single VERIFY
  re-analysis,
* tracked activities, their bounded observation history and alerts
  (including alert lifecycle events).

Restore is always performed into the STOPPED monitoring state. Monitoring is
never resumed automatically.

This is a local JSON snapshot only. It is NOT PostgreSQL persistence and does
not replace the existing Threat Knowledge Base JSON store or the append-only
decision journal. Secrets, raw packet payloads and raw telemetry events are
never persisted: window payload events are reduced to the safe scalar fields
needed by the feature adapter.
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

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_STATE_PATH",
    "SCHEMA_VERSION",
    "RuntimeStateError",
    "SnapshotNotFoundError",
    "state_path",
    "snapshot_state",
    "save_state",
    "load_state",
    "restore_state",
    "recovery_status",
    "status_summary",
    "reset_recovery_status",
]

DEFAULT_STATE_PATH = Path("data/processed/runtime_state.json")
SCHEMA_VERSION = 1
PERSISTENCE_KIND = "json_snapshot"

# Production default. Tests redirect this module attribute to a temporary path.
state_path: Path = DEFAULT_STATE_PATH

_write_lock = threading.Lock()

# Only these scalar event fields are needed by the unchanged feature adapter
# and behaviour vector builder. Destination identifiers, ports, source,
# metadata and any payload-like fields are deliberately excluded.
_SAFE_EVENT_FIELDS = (
    "timestamp",
    "connection_duration",
    "packet_count",
    "byte_count",
    "protocol",
    "event_type",
)

# Keys that must never be written into the runtime snapshot.
_FORBIDDEN_KEYS = frozenset(
    {
        "payload",
        "raw_payload",
        "raw_payloads",
        "raw_events",
        "events",
        "secret",
        "secrets",
        "token",
        "password",
        "api_key",
        "authorization",
    }
)

_last_recovery: Dict[str, Any] = {
    "restored": False,
    "status": "not_loaded",
    "detail": "Runtime state has not been loaded from a snapshot.",
}


class RuntimeStateError(RuntimeError):
    """Base error for runtime snapshot read/write failures."""


class SnapshotNotFoundError(RuntimeStateError):
    """The configured runtime snapshot file does not exist."""


def reset_recovery_status() -> None:
    """Reset the recovery status to its initial (not loaded) value."""
    _last_recovery.clear()
    _last_recovery.update(
        {
            "restored": False,
            "status": "not_loaded",
            "detail": "Runtime state has not been loaded from a snapshot.",
        }
    )


def _finite_float(value: Any) -> Optional[float]:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(out):
        return None
    return out


def _clean_scalar(value: Any) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        out = _finite_float(value)
        return out if out is not None else None
    if isinstance(value, str):
        return value
    return None


def _strip_forbidden(value: Any) -> Any:
    """Recursively copy JSON-like data while dropping forbidden keys."""
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if name.lower() in _FORBIDDEN_KEYS:
                continue
            out[name] = _strip_forbidden(item)
        return out
    if isinstance(value, list):
        return [_strip_forbidden(item) for item in value]
    if isinstance(value, tuple):
        return [_strip_forbidden(item) for item in value]
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if value is None or isinstance(value, (str, int, bool)):
        return value
    return str(value)


def _sanitize_payloads(payloads: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only the safe fields needed to re-analyse a stored window."""
    clean: Dict[str, Any] = {}
    for wid, payload in (payloads or {}).items():
        if not isinstance(payload, dict):
            continue
        key = str(payload.get("window_id") or wid or "").strip()
        if not key:
            continue
        features: Dict[str, Any] = {}
        for name, value in (payload.get("features") or {}).items():
            scalar = _clean_scalar(value)
            if scalar is not None:
                features[str(name)] = scalar
        events: List[Dict[str, Any]] = []
        for event in payload.get("events") or []:
            if not isinstance(event, dict):
                continue
            row: Dict[str, Any] = {}
            for field in _SAFE_EVENT_FIELDS:
                if field not in event:
                    continue
                scalar = _clean_scalar(event.get(field))
                if scalar is not None:
                    row[field] = scalar
            events.append(row)
        entry: Dict[str, Any] = {
            "window_id": key,
            "timestamp": _finite_float(payload.get("timestamp")) or 0.0,
            "features": features,
            "events": events,
        }
        activity_id = str(payload.get("activity_id") or "").strip()
        if activity_id:
            entry["activity_id"] = activity_id
        clean[key] = entry
    return clean


def snapshot_state() -> Dict[str, Any]:
    """Build the JSON-serialisable runtime snapshot from in-memory services."""
    from backend.app.services import activity_tracking_service, monitoring_service

    monitoring = monitoring_service.runtime_snapshot()
    tracking = activity_tracking_service.runtime_snapshot()
    return {
        "schema_version": SCHEMA_VERSION,
        "persistence": PERSISTENCE_KIND,
        "saved_at": time.time(),
        "monitoring_state": monitoring_service.MON.state.value,
        "source": copy.deepcopy(
            monitoring.get("source")
            or {"source_type": "controlled", "replay_file": None}
        ),
        "windows": _strip_forbidden(copy.deepcopy(monitoring.get("windows") or [])),
        "window_payloads": _sanitize_payloads(
            copy.deepcopy(monitoring.get("window_payloads") or {})
        ),
        "activities": _strip_forbidden(copy.deepcopy(tracking.get("activities") or [])),
        "alerts": _strip_forbidden(copy.deepcopy(tracking.get("alerts") or [])),
    }


def _resolve_path(path: Optional[Path]) -> Path:
    return Path(path) if path is not None else Path(state_path)


def save_state(path: Optional[Path] = None) -> Dict[str, Any]:
    """Atomically write the runtime snapshot to ``path`` (or configured path).

    Writes a temporary file in the same directory, flushes and fsyncs it, then
    replaces the target with ``os.replace``. On any failure the temporary file
    is removed, the previous target is left intact and ``RuntimeStateError`` is
    raised.
    """
    target = _resolve_path(path)
    data = snapshot_state()
    try:
        text = json.dumps(data, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except Exception as exc:
        raise RuntimeStateError(f"runtime state snapshot could not be serialized: {exc}") from exc

    with _write_lock:
        tmp_name: Optional[str] = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
            )
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
            tmp_name = None
        except Exception as exc:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise RuntimeStateError(
                f"runtime state snapshot write to {target} failed: {exc}"
            ) from exc

    return {
        "saved": True,
        "path": str(target),
        "saved_at": data["saved_at"],
        "windows": len(data["windows"]),
        "window_payloads": len(data["window_payloads"]),
        "activities": len(data["activities"]),
        "alerts": len(data["alerts"]),
    }


def _validate_snapshot(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise RuntimeStateError("runtime state snapshot must be a JSON object")
    version = data.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise RuntimeStateError(
            f"unsupported runtime state schema_version: {version!r}"
        )
    for key, id_field in (
        ("windows", "window_id"),
        ("activities", "activity_id"),
        ("alerts", "alert_id"),
    ):
        items = data.get(key, [])
        if not isinstance(items, list):
            raise RuntimeStateError(f"runtime state field {key!r} must be a list")
        for index, record in enumerate(items):
            if not isinstance(record, dict):
                raise RuntimeStateError(
                    f"runtime state {key}[{index}] must be an object"
                )
            if not str(record.get(id_field) or "").strip():
                raise RuntimeStateError(
                    f"runtime state {key}[{index}] requires {id_field}"
                )
    payloads = data.get("window_payloads", {})
    if not isinstance(payloads, dict):
        raise RuntimeStateError("runtime state field 'window_payloads' must be an object")
    for key, payload in payloads.items():
        if not isinstance(payload, dict):
            raise RuntimeStateError(
                f"runtime state window_payloads[{key!r}] must be an object"
            )
        if not str(payload.get("window_id") or key or "").strip():
            raise RuntimeStateError(
                f"runtime state window_payloads[{key!r}] requires window_id"
            )
    return data


def load_state(path: Optional[Path] = None) -> Dict[str, Any]:
    """Read and validate the snapshot; raises RuntimeStateError on any problem."""
    target = _resolve_path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise SnapshotNotFoundError(f"runtime state snapshot not found: {target}") from exc
    except OSError as exc:
        raise RuntimeStateError(f"runtime state snapshot read failed: {exc}") from exc
    try:
        data = json.loads(raw)
    except Exception as exc:
        raise RuntimeStateError(f"runtime state snapshot is malformed JSON: {exc}") from exc
    return _validate_snapshot(data)


def _force_monitoring_stopped() -> None:
    from backend.app.services import monitoring_service

    monitoring_service._halt_auto_thread()
    monitoring_service.MON.stop()


def restore_state(path: Optional[Path] = None) -> Dict[str, Any]:
    """Restore runtime state from a snapshot into the STOPPED monitoring state.

    Missing, malformed or unsupported snapshots are handled safely: the stored
    in-memory data is left untouched, monitoring is stopped, and a truthful
    non-restored status is returned. Never raises on snapshot problems and
    never resumes monitoring automatically.
    """
    target = _resolve_path(path)
    try:
        data = load_state(target)
    except SnapshotNotFoundError as exc:
        _force_monitoring_stopped()
        _last_recovery.clear()
        _last_recovery.update(
            {
                "restored": False,
                "status": "no_snapshot",
                "path": str(target),
                "at": time.time(),
                "detail": str(exc),
            }
        )
        return dict(_last_recovery)
    except Exception as exc:
        logger.warning("runtime state snapshot restore skipped: %s", exc)
        _force_monitoring_stopped()
        _last_recovery.clear()
        _last_recovery.update(
            {
                "restored": False,
                "status": "error",
                "path": str(target),
                "at": time.time(),
                "detail": str(exc),
            }
        )
        return dict(_last_recovery)

    from backend.app.services import activity_tracking_service, monitoring_service

    prepared_monitoring = None
    try:
        prepared_monitoring = monitoring_service.prepare_runtime_snapshot_restore(data)
        prepared_tracking = activity_tracking_service.prepare_runtime_snapshot_restore(data)
        monitoring_service._halt_auto_thread()
        monitoring_service.MON.stop()
        monitoring_service.MON.state = monitoring_service.MonitorState.STOPPED
        old_monitoring = monitoring_service.capture_runtime_restore_point()
        old_tracking = activity_tracking_service.capture_runtime_state()
        try:
            monitoring_service.apply_prepared_runtime_snapshot(prepared_monitoring)
            activity_tracking_service.apply_prepared_runtime_snapshot(prepared_tracking)
            monitoring_service._halt_auto_thread()
            monitoring_service.MON.state = monitoring_service.MonitorState.STOPPED
        except Exception:
            monitoring_service.restore_runtime_restore_point(old_monitoring)
            activity_tracking_service.apply_prepared_runtime_snapshot(old_tracking)
            raise
    except Exception as exc:
        logger.warning("runtime state snapshot restore failed: %s", exc)
        _force_monitoring_stopped()
        _last_recovery.clear()
        _last_recovery.update(
            {
                "restored": False,
                "status": "error",
                "path": str(target),
                "at": time.time(),
                "detail": f"runtime state restore failed: {exc}",
            }
        )
        return dict(_last_recovery)

    source = (prepared_monitoring or {}).get("source") or {}
    source_fallback = bool(source.get("fallback", False))
    source_detail = str(source.get("detail") or "").strip()
    detail_message = (
        "Runtime state restored from snapshot. Monitoring remains STOPPED "
        "and must be started manually."
    )
    if source_fallback and source_detail:
        detail_message = f"{detail_message} Source fallback: {source_detail}."
    _last_recovery.clear()
    _last_recovery.update(
        {
            "restored": True,
            "status": "restored",
            "path": str(target),
            "at": time.time(),
            "saved_at": data.get("saved_at"),
            "windows": len(data.get("windows") or []),
            "window_payloads": len(data.get("window_payloads") or {}),
            "activities": len(data.get("activities") or []),
            "alerts": len(data.get("alerts") or []),
            "monitoring_state": "STOPPED",
            "source_type": source.get("source_type", "controlled"),
            "source_fallback": source_fallback,
            "detail": detail_message,
        }
    )
    return dict(_last_recovery)


def recovery_status() -> Dict[str, Any]:
    """Return the last recovery status (never claims success without restore)."""
    return copy.deepcopy(_last_recovery)


def status_summary() -> Dict[str, Any]:
    """Small status block for the monitoring status response."""
    return {
        "persistence": PERSISTENCE_KIND,
        "configured_path": str(state_path),
        "recovery": recovery_status(),
    }
