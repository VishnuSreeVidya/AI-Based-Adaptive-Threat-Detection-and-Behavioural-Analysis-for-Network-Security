from __future__ import annotations

from typing import Any, Dict, List

from monitoring.events import TelemetryEvent

__all__ = ["aggregate_events"]


def aggregate_events(events: List[TelemetryEvent]) -> Dict[str, Any]:
    if not events:
        return {
            "event_count": 0,
            "connection_count": 0,
            "data_volume": 0,
            "destination_count": 0,
            "new_destination_count": 0,
            "failed_connection_count": 0,
            "access_frequency": 0,
        }
    dests = set()
    for e in events:
        if e.destination_identifier:
            dests.add(e.destination_identifier)
    return {
        "event_count": len(events),
        "connection_count": len(events),
        "data_volume": sum(e.byte_count for e in events),
        "destination_count": len(dests),
        "new_destination_count": sum(1 for e in events if e.new_destination > 0),
        "failed_connection_count": sum(e.failed_connection_count for e in events),
        "access_frequency": len(events),
    }
