from fastapi import FastAPI
from fastapi.responses import JSONResponse

app = FastAPI(
    title="AI-Based Adaptive Threat Detection API",
    description="Research-grade API for network security threat detection (foundation).",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

@app.get("/health", tags=["Health"])
def health_check():
    return JSONResponse(content={"status": "ok"})
