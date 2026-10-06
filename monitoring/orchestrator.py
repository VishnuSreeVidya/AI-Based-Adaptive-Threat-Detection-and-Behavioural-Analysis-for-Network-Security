from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from monitoring.aggregator import aggregate_events
from monitoring.errors import MonitoringError, MonitoringValidationError
from monitoring.events import TelemetryEvent
from monitoring.limits import MonitorLimits
from monitoring.source import MonitoringSource
from monitoring.state import MonitorState
from monitoring.synthetic_source import SyntheticMonitoringSource
from monitoring.window import MonitoringWindow

from ml.risk.fuzzy_engine import RiskEngine
from ml.risk.decision import AdaptiveRiskDecision

__all__ = ["MonitoringOrchestrator"]


class MonitoringOrchestrator:
    def __init__(self, source: MonitoringSource | None = None, limits: MonitorLimits | None = None):
        self.source = source or SyntheticMonitoringSource()
        self.limits = limits or MonitorLimits()
        self.state = MonitorState.STOPPED
        self.events: List[TelemetryEvent] = []
        self.results: List[Dict[str, Any]] = []
        self._risk = RiskEngine()
        self._decide = AdaptiveRiskDecision()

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
        res = {
            "timestamp": ts,
            "window_id": wid,
            "monitoring_state": self.state.value,
            "features": feats,
            "malicious_probability": 0.1,
            "anomaly_score": 0.1,
            "initial_risk_score": 10.0,
            "behaviour_deviation_score": 5.0,
            "refined_risk_score": 10.0,
            "risk_category": "LOW",
            "decision": "ALLOW",
            "reasons": [],
            "top_contributors": [],
        }
        try:
            dec = self._decide.decide(
                initial_risk_score=res["initial_risk_score"],
                malicious_probability=res["malicious_probability"],
                anomaly_score=res["anomaly_score"],
                behaviour_deviation_score=res["behaviour_deviation_score"],
                top_contributors=[],
            )
            res.update(
                {
                    "refined_risk_score": dec.refined_risk_score,
                    "risk_category": dec.risk_category,
                    "decision": dec.decision,
                    "reasons": dec.reasons,
                }
            )
        except Exception:
            res["decision"] = "MONITORING_ERROR"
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
