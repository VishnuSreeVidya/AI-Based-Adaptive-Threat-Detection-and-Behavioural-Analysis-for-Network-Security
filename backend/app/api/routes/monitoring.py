from fastapi import APIRouter
from backend.app.api.schemas.monitoring import StatusResponse
from backend.app.services import monitoring_service

router = APIRouter()


@router.get("/monitoring/status")
def status():
    return monitoring_service.status()


@router.post("/monitoring/start")
def start():
    return monitoring_service.start()


@router.post("/monitoring/pause")
def pause():
    return monitoring_service.pause()


@router.post("/monitoring/stop")
def stop():
    return monitoring_service.stop()


@router.get("/monitoring/events")
def events():
    return {"events": monitoring_service.events()}
