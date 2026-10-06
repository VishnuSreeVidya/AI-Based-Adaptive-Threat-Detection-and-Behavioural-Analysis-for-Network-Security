from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()


@router.get("/health")
def health_check():
    return JSONResponse(content={"status": "ok"})


@router.get("/")
def root():
    return JSONResponse(
        content={
            "name": "AI Adaptive Threat Detection API",
            "version": "1.0.0",
            "status": "running",
        }
    )
