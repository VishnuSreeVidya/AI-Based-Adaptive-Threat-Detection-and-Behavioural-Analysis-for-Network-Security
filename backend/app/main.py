import logging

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
from backend.app.core.config import settings

logger = logging.getLogger(__name__)


def _resolve_log_level(value: object) -> int:
    """Map a configured level name to a logging level, defaulting to INFO.

    Guarantees a valid level even if the configured value is missing or
    unrecognised, so logging setup can never crash application startup.
    """
    if isinstance(value, str):
        resolved = getattr(logging, value.strip().upper(), None)
        if isinstance(resolved, int):
            return resolved
    return logging.INFO


def _configure_logging() -> None:
    """Console-only logging via the standard library.

    A single StreamHandler (stderr) is created; there is no file handler and no
    third-party dependency. When the environment has already configured logging
    (e.g. uvicorn or pytest), existing handlers are preserved and no duplicate
    handler is added; the configured LOG_LEVEL is still applied to the root
    logger so it is respected.
    """
    level = _resolve_log_level(settings.LOG_LEVEL)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
    else:
        root.setLevel(level)
    logger.setLevel(level)


_configure_logging()
logger.info("Console logging initialised")

app = FastAPI(
    title="AI-Based Adaptive Threat Detection API",
    description="Research-grade API for adaptive network threat detection, behavioural monitoring, and Threat Knowledge Base workflows.",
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


def _restore_runtime_state_on_startup() -> None:
    """Restore the local runtime snapshot into the STOPPED monitoring state."""
    from backend.app.services import runtime_state_store

    runtime_state_store.restore_state()


app.router.add_event_handler("startup", _restore_runtime_state_on_startup)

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
