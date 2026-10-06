from fastapi import APIRouter
from backend.app.api.schemas.behaviour import BehaviourRequest, BehaviourResponse
from backend.app.services import behaviour_service

router = APIRouter()


@router.post("/behaviour/analyze", response_model=BehaviourResponse)
def analyze(req: BehaviourRequest):
    res = behaviour_service.analyze(req.model_dump())
    return BehaviourResponse(**res)


@router.post("/behaviour/sandbox", response_model=BehaviourResponse)
def sandbox(req: BehaviourRequest):
    res = behaviour_service.analyze(req.model_dump())
    return BehaviourResponse(**res)
