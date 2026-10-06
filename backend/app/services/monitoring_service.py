from __future__ import annotations
from monitoring.orchestrator import MonitoringOrchestrator

MON = MonitoringOrchestrator()


def status() -> dict:
    return MON.status()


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
