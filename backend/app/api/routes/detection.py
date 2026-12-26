from fastapi import APIRouter, HTTPException
from backend.app.api.schemas.detection import DetectionRequest, DetectionResponse
from backend.app.services import detection_service
from monitoring.feature_adapter import FeatureAdapterError

router = APIRouter()


@router.post("/detection/analyze", response_model=DetectionResponse)
def analyze(req: DetectionRequest):
    """Analyze a RAW dataset-space feature vector with the real Phase 3/4 models.

    Input contract: ``features`` is a JSON object keyed by the dataset's 41
    feature names in their native, un-standardised units (e.g. IAT in
    nanoseconds, ``Protocol Type`` as the IANA code), in any order. Missing or
    non-numeric values are imputed with the fitted Phase 2 defaults, the vector
    is standardised exactly once with the Phase 2 scaler, and the real Phase
    3/4 models score the result. Pre-scaled (model-space) vectors must NOT be
    sent here - they would be standardised a second time. See
    ``monitoring.feature_adapter.transform_feature_dict``.
    """
    try:
        # Raw dataset-space feature mapping -> fitted Phase 2 preprocessing
        # applied exactly once -> model-space scoring.
        res = detection_service.analyze_raw(req.features)
    except (FileNotFoundError, FeatureAdapterError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Model/preprocessing artifact unavailable: {exc}. Regenerate it with the Phase 2-4 pipelines.",
        )
    return DetectionResponse(**res)
