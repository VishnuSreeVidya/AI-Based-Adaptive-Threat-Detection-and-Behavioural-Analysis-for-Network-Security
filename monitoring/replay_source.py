"""Safe local metadata replay source for monitoring windows.

Reads only allowlisted JSON or JSONL metadata files from one fixed replay
directory. Callers supply an allowlisted file name, never a filesystem path.
Every record is validated with the existing ``TelemetryEvent`` contract before
it becomes an event, malformed records are rejected, and at most five events
are yielded per monitoring window (the existing orchestrator limit).

This is metadata replay only. It does not capture packets, inspect payloads,
execute files or access the network.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from monitoring.errors import MonitoringValidationError
from monitoring.events import TelemetryEvent
from monitoring.source import MonitoringSource

__all__ = [
    "ReplayMetadataSource",
    "ReplaySourceError",
    "DEFAULT_REPLAY_DIR",
    "DEFAULT_REPLAY_FILE",
    "ALLOWED_REPLAY_FILES",
    "MAX_EVENTS_PER_WINDOW",
    "replay_dir",
    "list_available_replays",
]

DEFAULT_REPLAY_DIR = Path("monitoring/replay_fixtures")
DEFAULT_REPLAY_FILE = "normal_metadata.json"
ALLOWED_REPLAY_FILES = ("normal_metadata.json", "metadata_replay.jsonl")
MAX_EVENTS_PER_WINDOW = 5
SOURCE_LABEL = "replay"

# Production default fixed directory. Tests redirect this module attribute to a
# temporary directory; the API never accepts an arbitrary directory or path.
replay_dir: Path = DEFAULT_REPLAY_DIR

_ALLOWED_RECORD_KEYS = frozenset(
    {
        "timestamp",
        "source",
        "event_type",
        "protocol",
        "source_port",
        "destination_port",
        "destination_identifier",
        "packet_count",
        "byte_count",
        "connection_duration",
        "connection_frequency",
        "failed_connection_count",
        "new_destination",
        "metadata",
    }
)

_INT_FIELDS = (
    "source_port",
    "destination_port",
    "packet_count",
    "byte_count",
    "connection_frequency",
    "failed_connection_count",
    "new_destination",
)


class ReplaySourceError(ValueError):
    """Client-safe validation error for a replay metadata file."""


def _contains_payload_key(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if "payload" in str(key).lower():
                return True
            if _contains_payload_key(item):
                return True
    elif isinstance(value, list):
        return any(_contains_payload_key(item) for item in value)
    return False


def _require_number(value: Any, field: str, index: int) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReplaySourceError(f"record {index}: {field} must be a number")
    out = float(value)
    if not math.isfinite(out) or out < 0.0:
        raise ReplaySourceError(f"record {index}: {field} must be finite and non-negative")
    return out


def _require_int(record: Dict[str, Any], field: str, index: int, default: int = 0) -> int:
    if field not in record or record.get(field) is None:
        return default
    value = record.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReplaySourceError(f"record {index}: {field} must be an integer")
    if value < 0:
        raise ReplaySourceError(f"record {index}: {field} must be non-negative")
    return value


def _optional_text(record: Dict[str, Any], field: str, index: int, max_len: int = 200) -> Optional[str]:
    if field not in record or record.get(field) is None:
        return None
    value = record.get(field)
    if not isinstance(value, str):
        raise ReplaySourceError(f"record {index}: {field} must be a string")
    text = value.strip()
    if not text:
        return None
    return text[:max_len]


def _validate_record(record: Any, index: int) -> TelemetryEvent:
    if not isinstance(record, dict):
        raise ReplaySourceError(f"record {index}: must be a JSON object")
    unknown = set(record.keys()) - _ALLOWED_RECORD_KEYS
    if unknown:
        raise ReplaySourceError(
            f"record {index}: unexpected fields: {', '.join(sorted(map(str, unknown)))}"
        )
    if "timestamp" not in record:
        raise ReplaySourceError(f"record {index}: timestamp is required")
    timestamp = _require_number(record.get("timestamp"), "timestamp", index)

    event_type = record.get("event_type")
    if not isinstance(event_type, str) or not event_type.strip():
        raise ReplaySourceError(f"record {index}: event_type is required")

    protocol = _optional_text(record, "protocol", index, max_len=40)
    destination_identifier = _optional_text(
        record, "destination_identifier", index, max_len=200
    )
    source_text = record.get("source", SOURCE_LABEL)
    if source_text is not None and not isinstance(source_text, str):
        raise ReplaySourceError(f"record {index}: source must be a string")

    ints = {field: _require_int(record, field, index) for field in _INT_FIELDS}
    duration = 0.0
    if "connection_duration" in record and record.get("connection_duration") is not None:
        duration = _require_number(
            record.get("connection_duration"), "connection_duration", index
        )

    metadata = record.get("metadata")
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ReplaySourceError(f"record {index}: metadata must be an object")
        if _contains_payload_key(metadata):
            raise ReplaySourceError(f"record {index}: payload-containing metadata is rejected")

    event = TelemetryEvent(
        timestamp=timestamp,
        # Every replayed event is labelled explicitly as replay metadata.
        source=SOURCE_LABEL,
        event_type=event_type.strip()[:80],
        protocol=protocol,
        source_port=(
            ints["source_port"]
            if "source_port" in record and record.get("source_port") is not None
            else None
        ),
        destination_port=(
            ints["destination_port"]
            if "destination_port" in record and record.get("destination_port") is not None
            else None
        ),
        destination_identifier=destination_identifier,
        packet_count=ints["packet_count"],
        byte_count=ints["byte_count"],
        connection_duration=duration,
        connection_frequency=ints["connection_frequency"],
        failed_connection_count=ints["failed_connection_count"],
        new_destination=ints["new_destination"],
        metadata=metadata,
    )
    try:
        TelemetryEvent.validate(event)
    except MonitoringValidationError as exc:
        raise ReplaySourceError(f"record {index}: {exc}") from exc
    return event


def _parse_json_file(path: Path) -> List[Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ReplaySourceError(f"replay file {path.name} is malformed JSON: {exc}") from exc
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and set(data.keys()) == {"events"}:
        events = data.get("events")
        if isinstance(events, list):
            return events
    raise ReplaySourceError(
        f"replay file {path.name} must contain a JSON list of events or an "
        "object with only an 'events' list"
    )


def _parse_jsonl_file(path: Path) -> List[Any]:
    records: List[Any] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        raise ReplaySourceError(f"replay file {path.name} could not be read: {exc}") from exc
    for line_no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except Exception as exc:
            raise ReplaySourceError(
                f"replay file {path.name} line {line_no} is malformed JSON: {exc}"
            ) from exc
    return records


class ReplayMetadataSource(MonitoringSource):
    """Allowlisted local JSON/JSONL metadata replay source."""

    def __init__(
        self,
        file_name: str = DEFAULT_REPLAY_FILE,
        activity_id: Optional[str] = None,
    ):
        name = str(file_name or "").strip()
        if not name or name not in ALLOWED_REPLAY_FILES:
            raise ReplaySourceError(
                f"replay file is not allowlisted: {file_name!r}; allowed: "
                f"{', '.join(ALLOWED_REPLAY_FILES)}"
            )
        if "/" in name or "\\" in name or ".." in name or Path(name).name != name:
            raise ReplaySourceError(f"replay file is not allowlisted: {file_name!r}")

        root = Path(replay_dir).resolve()
        candidate = (root / name).resolve()
        if candidate.parent != root:
            raise ReplaySourceError("replay file path traversal is rejected")
        if not candidate.is_file():
            raise ReplaySourceError(f"replay file not found: {name}")
        suffix = candidate.suffix.lower()
        if suffix not in (".json", ".jsonl"):
            raise ReplaySourceError(f"unsupported replay format: {suffix or 'none'}")

        raw_records = (
            _parse_json_file(candidate)
            if suffix == ".json"
            else _parse_jsonl_file(candidate)
        )
        if not raw_records:
            raise ReplaySourceError(f"replay file {name} contains no events")

        # Validate every record before applying the per-window event limit.
        events = [
            _validate_record(record, index)
            for index, record in enumerate(raw_records, 1)
        ]
        total_records = len(events)
        truncated = total_records > MAX_EVENTS_PER_WINDOW
        self.events: List[TelemetryEvent] = events[:MAX_EVENTS_PER_WINDOW]

        self.source_type = SOURCE_LABEL
        self.label = SOURCE_LABEL
        self.file_name = name
        self.format = suffix.lstrip(".")
        self.scenario = "REPLAY"
        self.activity_id = str(activity_id or f"ACT-REPLAY-{candidate.stem.upper()}")
        self.provenance: Dict[str, Any] = {
            "source_type": SOURCE_LABEL,
            "label": SOURCE_LABEL,
            "file": name,
            "format": self.format,
            "event_count": len(self.events),
            "total_records": total_records,
            "truncated": truncated,
            "max_events_per_window": MAX_EVENTS_PER_WINDOW,
            "activity_id": self.activity_id,
        }

    def iter_events(self) -> Iterator[TelemetryEvent]:
        # Deterministic metadata replay: the same allowlisted file yields the
        # same bounded events for each window.
        yield from list(self.events)

    def close(self) -> None:
        pass


def list_available_replays() -> List[str]:
    """Return allowlisted replay files that exist in the fixed directory."""
    root = Path(replay_dir)
    available: List[str] = []
    for name in ALLOWED_REPLAY_FILES:
        try:
            if (root / name).is_file():
                available.append(name)
        except OSError:
            continue
    return available
