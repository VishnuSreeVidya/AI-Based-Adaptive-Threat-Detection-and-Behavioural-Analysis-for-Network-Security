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

__all__ = [
    "analyze_window",
    "build_behaviour_vector",
    "derive_detection_status",
    "BEHAVIOUR_SCENARIO_ID",
    "DETECTION_STATUSES",
]

BEHAVIOUR_SCENARIO_ID = "MONITORING_CONTROLLED_WINDOW"

# Automatic detection/behaviour STATUS of a window. This is NOT a risk level:
# risk stays LOW / MEDIUM / HIGH and is reported separately.
#   NORMAL       - benign classification, no anomaly flag, no MEDIUM/HIGH risk,
#                  and no HIGH behaviour signal (MEDIUM behaviour alone is
#                  ignored for a BENIGN/LOW-risk/ALLOW window)
#   SUSPICIOUS   - some suspicious evidence (or a MEDIUM risk window)
#   KNOWN ATTACK - known-threat detector fired on a failed-attempt burst
#   ANOMALOUS    - anomaly detector flagged a strong deviation from the
#                  learned benign behaviour without a known-attack pattern
DETECTION_STATUSES = ("NORMAL", "SUSPICIOUS", "KNOWN ATTACK", "ANOMALOUS")

# A known-attack pattern needs the known-threat classifier to fire AND a
# repeated failed-connection burst inside the same window.
KNOWN_ATTACK_MIN_FAILURES = 4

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


def _finite(value: Any, default: float = 0.0) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    if out != out or out in (float("inf"), float("-inf")):
        return default
    return out


def derive_detection_status(
    risk_category: Any,
    classification: Any,
    anomaly_score: Any,
    anomaly_score_threshold: Any,
    failed_connection_count: Any = 0,
    behaviour_category: Any = None,
    decision: Any = None,
) -> str:
    """Derive the automatic detection/behaviour STATUS of one window.

    Deterministic mapping of the EXISTING pipeline evidence (Phase 3 known
    threat RF, Phase 4 autoencoder, Phase 7 behaviour, Phase 8 refined risk):

        not suspicious at all            -> NORMAL
        MEDIUM risk window               -> SUSPICIOUS
        HIGH + known-threat + failure
          burst in the window            -> KNOWN ATTACK
        HIGH + anomaly detector flag     -> ANOMALOUS
        anything else suspicious         -> SUSPICIOUS

    MEDIUM behaviour alone does not make a BENIGN, LOW-risk, ALLOW window
    suspicious. HIGH behaviour, malicious classification, MEDIUM/HIGH risk and
    anomaly flags keep their existing detection rules.

    ``anomaly_score`` is the NORMALISED [0, 1] score and
    ``anomaly_score_threshold`` must be in the SAME score-space units
    (``detection_service.anomaly_score_threshold()``), so the flag matches the
    Phase 4 detector's own ``is_anomalous`` decision, including the strict
    bound: a score exactly at the threshold is NOT anomalous (mirrors
    ``reconstruction_error > threshold``).

    STATUS is produced by the pipeline only - the user never selects it - and
    it is deliberately NOT a risk level (risk stays LOW / MEDIUM / HIGH).
    """
    risk = str(risk_category or "UNKNOWN").upper()
    label = str(classification or "").upper()
    behaviour = str(behaviour_category or "").upper()
    decision_text = str(decision or "").upper()
    score = _finite(anomaly_score)
    try:
        threshold = float(anomaly_score_threshold)
    except (TypeError, ValueError):
        threshold = float("nan")
    # NaN-safe: an unavailable threshold never flags a window. Strict `>` is
    # deliberate: score == threshold maps to error == threshold, which the
    # detector does not flag.
    anomaly_flag = bool(threshold == threshold and score > threshold)

    behaviour_medium_ignored = (
        label == "BENIGN"
        and risk == "LOW"
        and decision_text == "ALLOW"
    )
    behaviour_signal = behaviour == "HIGH" or (
        behaviour == "MEDIUM" and not behaviour_medium_ignored
    )
    suspicious = (
        label == "MALICIOUS"
        or risk in ("MEDIUM", "HIGH")
        or behaviour_signal
        or anomaly_flag
    )
    if not suspicious:
        return "NORMAL"
    if risk == "MEDIUM":
        return "SUSPICIOUS"
    if risk == "HIGH":
        if (
            label == "MALICIOUS"
            and _finite(failed_connection_count) >= KNOWN_ATTACK_MIN_FAILURES
        ):
            return "KNOWN ATTACK"
        if anomaly_flag:
            return "ANOMALOUS"
        return "SUSPICIOUS"
    return "SUSPICIOUS"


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
        # Behavioural evidence published for the user-decision review workflow:
        # the observed feature values and their normal-baseline comparison.
        "behaviour_features": dict(behaviour_vector),
        "behaviour_feature_deviations": dict(
            (behaviour.get("deviations") or {}).get("feature_deviations") or {}
        ),
        "behavioural_adjustment": float(decision.behavioural_adjustment),
        "refined_risk_score": float(decision.refined_risk_score),
        "risk_category": str(decision.risk_category),
        # Automatic detection/behaviour status (NORMAL / SUSPICIOUS /
        # KNOWN ATTACK / ANOMALOUS) - independent from the risk level.
        "detection_status": derive_detection_status(
            risk_category=decision.risk_category,
            classification=detection["classification"],
            anomaly_score=detection["anomaly_score"],
            anomaly_score_threshold=detection_service.anomaly_score_threshold(),
            failed_connection_count=features.get("failed_connection_count"),
            behaviour_category=behaviour.get("category"),
            decision=decision.decision,
        ),
        "decision": str(decision.decision),
        "reasons": list(decision.reasons),
        "decision_trace": dict(decision.decision_trace),
        "feature_availability": dict(adapted.availability),
        # Compact GCAE attribution (model-scaled feature space). Anomaly is
        # not proof of attack; this explains reconstruction error only.
        "anomaly_explanation": dict(detection.get("anomaly_explanation") or {}),
    }
