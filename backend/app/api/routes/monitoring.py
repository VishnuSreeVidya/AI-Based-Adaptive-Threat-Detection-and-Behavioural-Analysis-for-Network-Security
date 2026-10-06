from fastapi import APIRouter, HTTPException
from monitoring.errors import MonitoringError
from backend.app.api.schemas.monitoring import StatusResponse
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
    return {"events": monitoring_service.events()}
