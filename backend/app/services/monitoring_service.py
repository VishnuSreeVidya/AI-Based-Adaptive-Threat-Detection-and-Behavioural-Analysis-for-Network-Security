from __future__ import annotations
from monitoring.controlled_source import ControlledTelemetrySource
from monitoring.orchestrator import MonitoringOrchestrator
from backend.app.services.window_analysis_service import analyze_window

MON = MonitoringOrchestrator(analyzer=analyze_window)


def status() -> dict:
    return MON.status()


def process_window(scenario: str = "NORMAL") -> dict:
    MON.source = ControlledTelemetrySource(scenario)
    return MON.process_window()


def start() -> dict:
    MON.start()
    return {"state": MON.state.value}


def pause() -> dict:
    MON.pause()
    return {"state": MON.state.value}


def resume() -> dict:
    MON.resume()
    return {"state": MON.state.value}


def stop() -> dict:
    MON.stop()
    return {"state": MON.state.value}


def events() -> list:
    return [r for r in MON.results]
