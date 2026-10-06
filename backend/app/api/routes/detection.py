from fastapi import APIRouter
from backend.app.api.schemas.detection import DetectionRequest, DetectionResponse
from backend.app.services import detection_service

router = APIRouter()


@router.post("/detection/analyze", response_model=DetectionResponse)
def analyze(req: DetectionRequest):
    res = detection_service.analyze(req.features)
    return DetectionResponse(**res)
