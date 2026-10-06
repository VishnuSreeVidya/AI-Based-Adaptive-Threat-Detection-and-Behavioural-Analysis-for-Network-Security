from fastapi import APIRouter
from backend.app.api.schemas.risk import RiskRequest, RiskResponse
from backend.app.services import risk_service

router = APIRouter()


@router.post("/risk/evaluate", response_model=RiskResponse)
def evaluate(req: RiskRequest):
    res = risk_service.evaluate(req.model_dump())
    return RiskResponse(**res)
