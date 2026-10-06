from fastapi import APIRouter, HTTPException
from backend.app.api.schemas.behaviour import BehaviourRequest, BehaviourResponse
from backend.app.services import behaviour_service

router = APIRouter()


def _run(req: BehaviourRequest) -> BehaviourResponse:
    try:
        res = behaviour_service.analyze(req.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return BehaviourResponse(**res)


@router.post("/behaviour/analyze", response_model=BehaviourResponse)
def analyze(req: BehaviourRequest):
    return _run(req)


@router.post("/behaviour/sandbox", response_model=BehaviourResponse)
def sandbox(req: BehaviourRequest):
    return _run(req)
