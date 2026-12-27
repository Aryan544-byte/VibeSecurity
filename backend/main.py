import sys
import asyncio

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    # Monkeypatch to force Uvicorn's reload workers to use Proactor
    asyncio.WindowsSelectorEventLoopPolicy = asyncio.WindowsProactorEventLoopPolicy

from pathlib import Path
from dotenv import load_dotenv

# Load backend/.env before any module reads the environment
load_dotenv(Path(__file__).resolve().parent / ".env")

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from api.routes import router
from api.payments import router as payments_router
from api.reports import router as reports_router
from utils.logger import get_logger

logger = get_logger(__name__)

app = FastAPI(
    title="Vibe Security API",
    description="Security audit tool for vibe-coded apps",
    version="0.1.0",
)

import os

ALLOWED_ORIGINS = [
    os.getenv("FRONTEND_URL", "http://localhost:5173"),
    "http://localhost:3000",
    "http://localhost:5173",
    "https://vibe-security.vercel.app",
    "https://vibesecurity.live",
    "https://www.vibesecurity.live"
]

# CORS — allow frontend to talk to backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include all routes
app.include_router(router, prefix="/api/v1")
app.include_router(payments_router, prefix="/api/v1")
app.include_router(reports_router, prefix="/api/v1")
from api.db import router as db_router
app.include_router(db_router, prefix="/api/v1")
from api.ai_routes import router as ai_router
app.include_router(ai_router, prefix="/api/v1")
from api.incidents import router as incidents_router
app.include_router(incidents_router, prefix="/api/v1")
from api.ownership import router as ownership_router
app.include_router(ownership_router, prefix="/api/v1")


@app.get("/")
async def root():
    return {
        "name": "Vibe Security",
        "version": "0.1.0",
        "status": "running",
        "docs": "/docs"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )