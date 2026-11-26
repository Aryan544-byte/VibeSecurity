"""
A small server that runs the code model on this computer, for the live website
to call through a tunnel. It does nothing else: it has no other route, and it
never stores or logs the code it is sent.

Run with model_service.bat, not directly, so the virtual environment is used.
"""
import hmac
import os
import sys
import time
from pathlib import Path
from typing import Dict

sys.path.append(str(Path(__file__).resolve().parent.parent.parent / "backend"))

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

import scanner.code_model as code_model

RATE_LIMIT = 60  # requests per minute per caller
MAX_FILES = 20
MAX_FILE_CHARS = 50_000

app = FastAPI(title="VibeSecurity model service (runs on this computer)")
_history: dict = {}


def check_token(authorization: str = Header(default="")) -> None:
    expected = os.getenv("MODEL_SERVICE_TOKEN", "")
    if len(expected) < 16:
        raise HTTPException(status_code=503, detail="MODEL_SERVICE_TOKEN is not set on this computer")
    given = authorization.removeprefix("Bearer ").strip()
    if not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Wrong token")


def check_rate(request: Request) -> None:
    now = time.time()
    key = request.client.host if request.client else "unknown"
    recent = [t for t in _history.get(key, []) if now - t < 60]
    if len(recent) >= RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests")
    recent.append(now)
    _history[key] = recent


class ScoreRequest(BaseModel):
    files: Dict[str, str] = Field(..., max_length=MAX_FILES)


@app.post("/score", dependencies=[Depends(check_token), Depends(check_rate)])
def score_endpoint(payload: ScoreRequest):
    files = {name: text[:MAX_FILE_CHARS] for name, text in list(payload.files.items())[:MAX_FILES]}
    # Always the model on THIS computer: never follow MODEL_SERVICE_URL, or a
    # misconfigured environment could make this call itself in a loop.
    result = code_model._review_local(files)
    return {
        "status": result["status"],
        "findings": result["findings"][:code_model.MAX_HINTS],
        # Code and scores stay on this computer; only the location is sent back
        "flagged": [{"file": f["file"], "first": f["first"]} for f in result["flagged"]],
    }


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": code_model._load() is not None}
