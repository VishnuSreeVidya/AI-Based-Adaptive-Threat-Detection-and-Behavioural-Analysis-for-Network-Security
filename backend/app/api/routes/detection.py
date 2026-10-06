from fastapi import APIRouter, HTTPException
from backend.app.api.schemas.detection import DetectionRequest, DetectionResponse
from backend.app.services import detection_service

router = APIRouter()


@router.post("/detection/analyze", response_model=DetectionResponse)
def analyze(req: DetectionRequest):
    try:
        res = detection_service.analyze(req.features)
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Trained model artifact unavailable: {exc}. Regenerate it with the Phase 3/4 training pipeline.",
        )
    return DetectionResponse(**res)
