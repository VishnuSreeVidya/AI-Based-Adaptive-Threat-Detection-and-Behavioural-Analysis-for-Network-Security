from fastapi import APIRouter
from backend.app.services import threat_service

router = APIRouter()


@router.get("/threats")
def list_threats():
    return threat_service.list_threats()
