"""Phase 14 window analysis service.

Composes the existing, unchanged ML services into one deterministic pipeline
for a single monitoring window:

    controlled telemetry window
        -> monitoring.feature_adapter   (41-feature contract + Phase 2 scaler)
        -> detection_service            (Phase 3 RF + Phase 4 GCAE + Phase 5 fuzzy risk)
        -> behaviour_service            (Phase 7 baseline deviation, custom features)
        -> ml.risk.decision             (Phase 8 adaptive refined risk + decision)

Nothing here re-implements model inference, scaling or refinement logic; the
service only adapts the controlled telemetry payload and wires the existing
services together. Inputs are CONTROLLED DEMO TELEMETRY, never captured
traffic.
"""

from __future__ import annotations

from typing import Any, Dict, List

from backend.app.services import behaviour_service, detection_service
from ml.risk.decision import AdaptiveRiskDecision
from monitoring.feature_adapter import adapt_window

__all__ = ["analyze_window", "build_behaviour_vector", "BEHAVIOUR_SCENARIO_ID"]

BEHAVIOUR_SCENARIO_ID = "MONITORING_CONTROLLED_WINDOW"

_DECISION = AdaptiveRiskDecision()

# Fields the Phase 7 behaviour scorer requires. Monitoring telemetry never
# observes host file/device activity, so those fields are explicit controlled
# zeros (not inferred, not fabricated).
MONITORING_ZERO_FIELDS = ("file_count", "bytes_read", "bytes_written", "device_change")


def build_behaviour_vector(
    features: Dict[str, Any], events: List[Dict[str, Any]]
) -> Dict[str, float]:
    """Map a monitoring window to the Phase 7 behaviour feature vocabulary.

    CONTROLLED MAPPING (documented, deterministic):
      * failed_connection_count (telemetry) -> failed_login_count (behaviour)
        both count rejected connection/authentication attempts in this
        controlled model; no credential or login data is collected.
      * duration = span of window event timestamps.
      * file/device fields are controlled zeros (not observable here).
    """
    stamps = []
    for e in events or []:
        try:
            stamps.append(float(e.get("timestamp")))
        except (TypeError, ValueError):
            continue
    span = (max(stamps) - min(stamps)) if len(stamps) >= 2 else 0.0
    if span < 0.0:
        span = 0.0

    def num(key: str, default: float = 0.0) -> float:
        try:
            value = float((features or {}).get(key, default))
        except (TypeError, ValueError):
            return default
        if value != value or value in (float("inf"), float("-inf")) or value < 0.0:
            return default
        return value

    vector: Dict[str, float] = {
        "file_count": 0.0,
        "bytes_read": 0.0,
        "bytes_written": 0.0,
        "data_volume": num("data_volume"),
        "connection_count": num("connection_count"),
        "failed_login_count": num("failed_connection_count"),
        "destination_count": num("destination_count"),
        "new_destination_count": num("new_destination_count"),
        "access_frequency": num("access_frequency"),
        "duration": span,
        "event_count": num("event_count", float(len(events or []))),
        "device_change": 0.0,
    }
    return vector


def analyze_window(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Run the full ML pipeline for one aggregated monitoring window."""
    if not isinstance(payload, dict):
        raise TypeError("window payload must be a dict")
    features = dict(payload.get("features") or {})
    events: List[Dict[str, Any]] = [dict(e) for e in (payload.get("events") or [])]

    adapted = adapt_window(features, events)

    detection = detection_service.analyze(adapted.model)

    behaviour_vector = build_behaviour_vector(features, events)
    behaviour = behaviour_service.analyze(
        {"scenario": BEHAVIOUR_SCENARIO_ID, "features": behaviour_vector}
    )
    deviations = behaviour.get("deviations") or {}
    top_contributors = deviations.get("top_contributors") or []

    decision = _DECISION.decide(
        initial_risk_score=detection["initial_risk_score"],
        malicious_probability=detection["malicious_probability"],
        anomaly_score=detection["anomaly_score"],
        behaviour_deviation_score=behaviour["behaviour_deviation_score"],
        deviation_category=behaviour.get("category"),
        top_contributors=top_contributors,
    )

    return {
        "malicious_probability": float(detection["malicious_probability"]),
        "classification": str(detection["classification"]),
        "anomaly_score": float(detection["anomaly_score"]),
        "initial_risk_score": float(detection["initial_risk_score"]),
        "initial_risk_category": str(detection.get("initial_risk_category", "LOW")),
        "missing_feature_count": int(detection.get("missing_feature_count", 0)),
        "behaviour_deviation_score": float(behaviour["behaviour_deviation_score"]),
        "behaviour_category": str(behaviour.get("category", "LOW")),
        "behaviour_top_contributors": top_contributors,
        "behavioural_adjustment": float(decision.behavioural_adjustment),
        "refined_risk_score": float(decision.refined_risk_score),
        "risk_category": str(decision.risk_category),
        "decision": str(decision.decision),
        "reasons": list(decision.reasons),
        "decision_trace": dict(decision.decision_trace),
        "feature_availability": dict(adapted.availability),
    }
