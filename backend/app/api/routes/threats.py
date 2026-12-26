from fastapi import APIRouter, HTTPException

from backend.app.api.schemas.threats import (
    LearningApprovalRequest,
    ThreatReviewRequest,
)
from backend.app.services import learning_service, threat_service

router = APIRouter()


@router.get("/threats")
def list_threats():
    return threat_service.list_threats()


@router.get("/threats/learning")
def learning_history():
    """Persisted controlled-learning versions and approval history."""
    try:
        return learning_service.get_learning_state()
    except learning_service.LearningError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/threats/{candidate_id}/approve-for-learning")
def approve_for_learning(candidate_id: str, req: LearningApprovalRequest):
    """Explicitly approve one VERIFIED_THREAT candidate for controlled learning."""
    try:
        return learning_service.approve_for_learning(
            candidate_id=candidate_id,
            reason=req.reason,
            actor=req.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except learning_service.DuplicateLearningApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except learning_service.LearningError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/threats/{candidate_id}/review")
def review_candidate(candidate_id: str, req: ThreatReviewRequest):
    """Explicit human review for an existing TKB candidate."""
    try:
        return threat_service.review_candidate(
            candidate_id=candidate_id,
            action=req.action,
            reason=req.reason,
            actor=req.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
