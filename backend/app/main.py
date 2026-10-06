from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.routes import (
    health,
    detection,
    risk,
    behaviour,
    monitoring,
    threats,
)

app = FastAPI(
    title="AI-Based Adaptive Threat Detection API",
    description="Research-grade API for network security threat detection (Phases 1-11).",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.include_router(health.router, tags=["Health"])
app.include_router(detection.router, prefix="/api/v1", tags=["Detection"])
app.include_router(risk.router, prefix="/api/v1", tags=["Risk"])
app.include_router(behaviour.router, prefix="/api/v1", tags=["Behaviour"])
app.include_router(monitoring.router, prefix="/api/v1", tags=["Monitoring"])
app.include_router(threats.router, prefix="/api/v1", tags=["Threats"])

# Phase 12: allow the local React development server to call this API.
# Origins are restricted to the Vite dev server host; no wildcard.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/", tags=["Root"])
def root():
    return JSONResponse(
        content={
            "name": "AI Adaptive Threat Detection API",
            "version": "1.0.0",
            "status": "running",
        }
    )


@app.get("/health", tags=["Health"])
def health_check():
    return JSONResponse(content={"status": "ok"})
