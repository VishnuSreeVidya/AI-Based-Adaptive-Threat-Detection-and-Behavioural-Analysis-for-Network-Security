"""Deterministic, bounded controlled-telemetry scenarios for Phase 14.

These events are *controlled demo telemetry*: they are generated from fixed
constants (no capture, no packet inspection, no network access) purely so the
monitoring -> ML integration can be exercised reproducibly. They are NOT
recorded traffic and must never be described as real network features.

Scenario vocabulary (<= 5 events per window, matching the orchestrator's
per-window collection cap):

* NORMAL        - short session with a known destination (repeat browsing).
* SUSPICIOUS    - fan-out to several new destinations with failed attempts.
* HIGH_RISK     - repeated failed connection attempts to one new destination.
* ANOMALOUS     - unusually large, uniform bursts over DNS.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterator, List, Tuple

from monitoring.events import TelemetryEvent
from monitoring.source import MonitoringSource

__all__ = ["ControlledTelemetrySource", "SCENARIOS", "BASE_TIMESTAMP"]

SCENARIOS: Tuple[str, ...] = ("NORMAL", "SUSPICIOUS", "HIGH_RISK", "ANOMALOUS")

# Fixed epoch so timestamps (and therefore IAT/Duration) never vary between
# runs: identical scenario => identical adapted feature vector.
BASE_TIMESTAMP = 1_700_000_000.0

DEFAULT_SOURCE = "controlled-demo"


def _ev(
    offset: float,
    event_type: str,
    protocol: str,
    dst: str,
    dst_port: int,
    packets: int,
    byte_count: int,
    duration: float,
    failed: int = 0,
    new_dest: int = 0,
    src_port: int = 51000,
) -> TelemetryEvent:
    return TelemetryEvent(
        timestamp=BASE_TIMESTAMP + offset,
        source=DEFAULT_SOURCE,
        event_type=event_type,
        protocol=protocol,
        source_port=src_port,
        destination_port=dst_port,
        destination_identifier=f"{dst}:{dst_port}",
        packet_count=packets,
        byte_count=byte_count,
        connection_duration=duration,
        connection_frequency=1,
        failed_connection_count=failed,
        new_destination=new_dest,
        metadata={"scenario_controlled": True},
    )


def _normal() -> List[TelemetryEvent]:
    # Established session with a known destination (no SYN/FIN captured, no
    # new destination). Constants are chosen so the derived 41-feature vector
    # lands on the benign-class training medians (see the Phase 14 report):
    #   gaps 0.1665 s (median) -> IAT 166,516,302 ns (benign median)
    #   span 99 s              -> Duration 99 s (benign median)
    #   sum(connection_duration) 0.11 s -> Rate = 11 / 0.11 = 100 pps
    #   packets/bytes          -> Tot sum 3433, Min 66, Max 1242, AVG 312
    dst, port, proto = "203.0.113.10", 443, "HTTPS"
    plan = [
        (0.0000, 0.0500, 1, 66),
        (0.1665, 0.0300, 1, 1242),
        (0.3330, 0.0150, 3, 750),
        (0.4995, 0.0100, 3, 900),
        (99.000, 0.0050, 3, 475),
    ]
    return [
        _ev(offset, "data", proto, dst, port, packets, byte_count, duration)
        for offset, duration, packets, byte_count in plan
    ]


def _suspicious() -> List[TelemetryEvent]:
    # Failed connection attempts plus a little data over TLS to a new
    # destination fan-out. Timing (~83 ms) and the failure/new-destination
    # signals place the window in the middle risk band: benign-class packet
    # statistics, attack-class inter-arrival time.
    dst_a, dst_b, dst_c, port, proto = "198.51.100.23", "198.51.100.24", "198.51.100.25", 443, "HTTPS"
    plan = [
        (0.0000, "connection_failed", dst_a, 64.0, 2, 132, 1, 1),
        (0.0831, "connection_failed", dst_b, 0.05, 1, 800, 1, 1),
        (0.1662, "connection_failed", dst_c, 0.02, 2, 1000, 1, 1),
        (0.2493, "data", dst_c, 0.02, 2, 500, 0, 0),
        (64.000, "data", dst_c, 0.05, 2, 240, 0, 0),
    ]
    return [
        _ev(
            offset,
            event_type,
            proto,
            dst,
            port,
            packets,
            byte_count,
            duration,
            failed=failed,
            new_dest=new_dest,
        )
        for (
            offset,
            event_type,
            dst,
            duration,
            packets,
            byte_count,
            failed,
            new_dest,
        ) in plan
    ]


def _high_risk() -> List[TelemetryEvent]:
    # Repeated failed attempts against a single new destination. The rare SSH
    # indicator and the repeated failures are what separate it from the
    # SUSPICIOUS band; timing (~83 ms) tracks the attack-class median.
    dst, port, proto = "192.0.2.77", 22, "SSH"
    plan = [
        (0.0000, 64.0, 1, 44, 1, 1),
        (0.0831, 0.001, 1, 40, 1, 0),
        (0.1662, 0.001, 1, 40, 1, 0),
        (0.2493, 0.001, 1, 40, 1, 0),
        (64.000, 0.001, 1, 40, 1, 0),
    ]
    return [
        _ev(offset, "connection_failed", proto, dst, port, packets, byte_count, duration, failed=failed, new_dest=new_dest)
        for offset, duration, packets, byte_count, failed, new_dest in plan
    ]


def _anomalous() -> List[TelemetryEvent]:
    # Uniform, oversized DNS bursts: strong deviation from normal packet-size
    # and volume statistics without resembling any specific attack signature.
    dst, port, proto = "192.0.2.53", 53, "DNS"
    plan = [
        (0.0000, 64.0, 48, 60000, 1),
        (0.0831, 0.01, 48, 60000, 0),
        (0.1662, 0.01, 48, 60000, 0),
        (0.2493, 0.01, 48, 60000, 0),
        (64.000, 0.01, 48, 60000, 0),
    ]
    return [
        _ev(offset, "data", proto, dst, port, packets, byte_count, duration, new_dest=new_dest)
        for offset, duration, packets, byte_count, new_dest in plan
    ]


_BUILDERS: Dict[str, Callable[[], List[TelemetryEvent]]] = {
    "NORMAL": _normal,
    "SUSPICIOUS": _suspicious,
    "HIGH_RISK": _high_risk,
    "ANOMALOUS": _anomalous,
}


class ControlledTelemetrySource(MonitoringSource):
    """Deterministic local scenario source (no capture, no network access).

    The same scenario re-yields the same events on every window so that a
    given scenario is reproducible across runs, processes and tests.

    ``activity_id`` optionally correlates several windows that describe the
    SAME controlled activity (Core Idea 2: detect suspicious behaviour after
    allowing activity). It is a plain identifier carried from the controlled
    source to the analysis pipeline; it does not change the telemetry itself.
    """

    def __init__(self, scenario: str = "NORMAL", activity_id: str | None = None):
        name = str(scenario).upper()
        if name not in _BUILDERS:
            raise ValueError(
                f"unknown controlled scenario {scenario!r}; expected one of {', '.join(SCENARIOS)}"
            )
        self.scenario = name
        self.activity_id = str(activity_id) if activity_id is not None else None
        self.events: List[TelemetryEvent] = list(_BUILDERS[name]())

    def iter_events(self) -> Iterator[TelemetryEvent]:
        yield from list(self.events)

    def close(self) -> None:
        pass
