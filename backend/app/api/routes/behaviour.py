from fastapi import APIRouter, HTTPException
from backend.app.api.schemas.behaviour import (
    BehaviourRequest,
    BehaviourResponse,
    SandboxVerifyRequest,
    SandboxVerifyResponse,
)
from backend.app.services import behaviour_service, sandbox_verification_service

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


@router.post("/sandbox/verify", response_model=SandboxVerifyResponse)
def sandbox_verify(req: SandboxVerifyRequest):
    try:
        return SandboxVerifyResponse(
            **sandbox_verification_service.verify(
                window_id=req.window_id,
                candidate_id=req.candidate_id,
                scenario=req.scenario,
            )
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=500, detail="sandbox evidence persistence failed"
        ) from exc
