from fastapi import APIRouter, HTTPException
from monitoring.errors import MonitoringError
from backend.app.api.schemas.monitoring import (
    ActionRequest,
    AlertLifecycleRequest,
    ProcessRequest,
    SourceRequest,
    StatusResponse,
    VerifyRequest,
)
from backend.app.services import monitoring_service

router = APIRouter()


def _transition(call) -> dict:
    try:
        return call()
    except MonitoringError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/monitoring/status")
def status():
    return monitoring_service.status()


@router.post("/monitoring/start")
def start():
    return _transition(monitoring_service.start)


@router.post("/monitoring/pause")
def pause():
    return _transition(monitoring_service.pause)


@router.post("/monitoring/resume")
def resume():
    return _transition(monitoring_service.resume)


@router.post("/monitoring/stop")
def stop():
    return _transition(monitoring_service.stop)


@router.get("/monitoring/events")
def events():
    """Every stored window - active AND history (full audit/regression feed)."""
    return {"events": monitoring_service.events()}


@router.get("/monitoring/active")
def active():
    """ACTIVE MONITORING: every stored window, including in-place BLOCKED records."""
    return {"events": monitoring_service.active_events()}


@router.get("/monitoring/history")
def history():
    """SECURITY / MONITORING HISTORY: BLOCKED records retained for audit."""
    return {"events": monitoring_service.history_events()}


@router.get("/monitoring/timeline")
def timeline(limit: int = 200):
    """Read-only chronological merge of monitoring windows and behaviour alerts.

    Oldest first; bounded by ``limit`` (max 1000). Reuses the existing in-memory
    stores and never triggers inference, model loading or monitoring actions.
    """
    return monitoring_service.incident_timeline(limit)


# ---------------------------------------------------------------------------
# CORE IDEA 2: activities tracked after ALLOW + behaviour-change alerts
# ---------------------------------------------------------------------------


@router.get("/monitoring/activities")
def activities():
    """Tracked controlled activities and their current monitoring state."""
    return {"activities": monitoring_service.activities()}


@router.get("/monitoring/alerts")
def alerts():
    """Alerts raised when a previously ALLOWED activity later changed behaviour."""
    return {"alerts": monitoring_service.alerts()}


@router.get("/monitoring/activities/{activity_id}")
def activity_detail(activity_id: str):
    """One activity with observations, alerts and historical backtracking."""
    return _transition(lambda: monitoring_service.activity(activity_id))


@router.get("/monitoring/alerts/{alert_id}")
def alert_detail(alert_id: str):
    """One alert with both its original ALLOWED analysis and updated analysis."""
    return _transition(lambda: monitoring_service.alert(alert_id))


@router.post("/monitoring/alerts/{alert_id}/acknowledge")
def alert_acknowledge(alert_id: str, req: AlertLifecycleRequest | None = None):
    body = req or AlertLifecycleRequest()
    return _transition(
        lambda: monitoring_service.acknowledge_alert(alert_id, actor=body.actor, note=body.note)
    )


@router.post("/monitoring/alerts/{alert_id}/resolve")
def alert_resolve(alert_id: str, req: AlertLifecycleRequest | None = None):
    body = req or AlertLifecycleRequest()
    return _transition(
        lambda: monitoring_service.resolve_alert(
            alert_id, reason=body.reason or "MANUALLY_RESOLVED", actor=body.actor
        )
    )


@router.post("/monitoring/alerts/{alert_id}/reopen")
def alert_reopen(alert_id: str, req: AlertLifecycleRequest | None = None):
    body = req or AlertLifecycleRequest()
    return _transition(
        lambda: monitoring_service.reopen_alert(
            alert_id, reason=body.reason or "REOPENED", actor=body.actor
        )
    )


@router.post("/monitoring/source")
def select_source(req: SourceRequest):
    """Select controlled scenarios or an allowlisted local replay metadata file."""
    return _transition(
        lambda: monitoring_service.set_source(req.source_type, req.replay_file)
    )


@router.post("/monitoring/process")
def process(req: ProcessRequest):
    return _transition(lambda: monitoring_service.process_window(req.scenario))


# ---------------------------------------------------------------------------
# User-decision workflow (Phase 15): Behaviour Analysis Report + decisions
# ---------------------------------------------------------------------------


@router.get("/monitoring/review/{window_id}")
def review(window_id: str):
    """Behaviour Analysis Report for one monitoring window."""
    return _transition(lambda: monitoring_service.review_report(window_id))


@router.post("/monitoring/action")
def action(req: ActionRequest):
    """Record ALLOW/BLOCK, or run the single VERIFY re-analysis."""
    return _transition(lambda: monitoring_service.apply_action(req.window_id, req.action))


@router.post("/monitoring/verify")
def verify(req: VerifyRequest):
    """Explicit verification endpoint (alias of action=VERIFY)."""
    return _transition(
        lambda: monitoring_service.verify_action(req.window_id, req.action)
    )
