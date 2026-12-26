from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, List, Optional

from monitoring.aggregator import aggregate_events
from monitoring.errors import MonitoringError, MonitoringValidationError
from monitoring.events import TelemetryEvent
from monitoring.limits import MonitorLimits
from monitoring.source import MonitoringSource
from monitoring.state import MonitorState
from monitoring.synthetic_source import SyntheticMonitoringSource
from monitoring.window import MonitoringWindow

logger = logging.getLogger(__name__)

__all__ = ["MonitoringOrchestrator"]

WindowAnalyzer = Callable[[Dict[str, Any]], Dict[str, Any]]

# Defaults used only when window analysis itself fails (e.g. a trained
# artifact is unavailable). Decisions are never hard-coded otherwise: they
# always come from the shared adaptive-risk pipeline.
ANALYSIS_FAILURE_DEFAULTS: Dict[str, Any] = {
    "malicious_probability": 0.0,
    "classification": "UNKNOWN",
    "anomaly_score": 0.0,
    "initial_risk_score": 0.0,
    "initial_risk_category": "UNKNOWN",
    "behaviour_deviation_score": 0.0,
    "behaviour_category": "UNKNOWN",
    "behavioural_adjustment": 0.0,
    "refined_risk_score": 0.0,
    "risk_category": "UNKNOWN",
    "detection_status": "UNKNOWN",
    "decision": "MONITORING_ERROR",
    "reasons": ["window analysis unavailable"],
    "top_contributors": [],
}


class MonitoringOrchestrator:
    # Lazily-resolved shared analyzer (backend window analysis service), so
    # importing this module never creates an import cycle with backend.app.
    _default_analyzer: Optional[WindowAnalyzer] = None

    def __init__(
        self,
        source: MonitoringSource | None = None,
        limits: MonitorLimits | None = None,
        analyzer: WindowAnalyzer | None = None,
    ):
        self.source = source or SyntheticMonitoringSource()
        self.limits = limits or MonitorLimits()
        self.state = MonitorState.STOPPED
        self.events: List[TelemetryEvent] = []
        self.results: List[Dict[str, Any]] = []
        self._analyzer = analyzer

    @classmethod
    def _resolve_default_analyzer(cls) -> WindowAnalyzer:
        if cls._default_analyzer is None:
            from backend.app.services.window_analysis_service import (  # noqa: PLC0415
                analyze_window,
            )

            cls._default_analyzer = analyze_window
        return cls._default_analyzer

    def _analyze_window(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        analyzer = self._analyzer or self._resolve_default_analyzer()
        result = analyzer(payload)
        if not isinstance(result, dict):
            raise MonitoringError("window analyzer returned a non-object result")
        return result


    def start(self) -> None:
        if self.state != MonitorState.STOPPED:
            raise MonitoringError("invalid transition")
        self.state = MonitorState.RUNNING

    def pause(self) -> None:
        if self.state != MonitorState.RUNNING:
            raise MonitoringError("invalid transition")
        self.state = MonitorState.PAUSED

    def resume(self) -> None:
        if self.state != MonitorState.PAUSED:
            raise MonitoringError("invalid transition")
        self.state = MonitorState.RUNNING

    def stop(self) -> None:
        if self.state in (MonitorState.STOPPED,):
            pass
        self.state = MonitorState.STOPPED
        try:
            self.source.close()
        except Exception:
            logger.warning("monitoring source close() failed", exc_info=True)
            pass

    def _collect_window_events(self, max_count: int = 10) -> List[TelemetryEvent]:
        evs: List[TelemetryEvent] = []
        for e in self.source.iter_events():
            try:
                TelemetryEvent.validate(e)
            except MonitoringValidationError:
                continue
            evs.append(e)
            if len(evs) >= max_count:
                break
        if len(self.events) + len(evs) > self.limits.max_in_memory_events:
            self.events = self.events[-self.limits.max_in_memory_events :]
        self.events.extend(evs)
        return evs

    def process_window(self, window_id: str | None = None) -> Dict[str, Any]:
        wid = window_id or f"w{int(time.time()*1000)}"
        if self.state not in (MonitorState.RUNNING, MonitorState.PAUSED):
            raise MonitoringError("monitor not active")
        w_events = self._collect_window_events(max_count=5)
        feats = aggregate_events(w_events)
        ts = time.time()
        activity_id = getattr(self.source, "activity_id", None)
        res: Dict[str, Any] = {
            "timestamp": ts,
            "window_id": wid,
            "monitoring_state": self.state.value,
            "source_scenario": getattr(self.source, "scenario", None),
            # Stable identity of the controlled activity this window observes
            # (None for uncorrelated windows). Used by Core Idea 2 tracking.
            "activity_id": activity_id,
            "features": feats,
        }
        payload = {
            "window_id": wid,
            "timestamp": ts,
            "activity_id": activity_id,
            "features": feats,
            "events": [e.to_dict() for e in w_events],
        }
        try:
            analysis = self._analyze_window(payload)
        except Exception as exc:  # analysis failures are reported, never raised
            analysis = dict(ANALYSIS_FAILURE_DEFAULTS)
            analysis["reasons"] = [f"window analysis failed: {exc}"]
            res["analysis_error"] = str(exc)
        res.update(analysis)
        for key, value in ANALYSIS_FAILURE_DEFAULTS.items():
            res.setdefault(key, value)
        if not res.get("top_contributors"):
            res["top_contributors"] = res.get("behaviour_top_contributors", [])
        self.results.append(res)
        while len(self.results) > self.limits.retention_limit:
            self.results.pop(0)
        return res


    def status(self) -> Dict[str, Any]:
        return {
            "state": self.state.value,
            "events_count": len(self.events),
            "results_count": len(self.results),
        }
