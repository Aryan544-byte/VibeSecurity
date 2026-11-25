"""
AI/ML Vulnerability Intelligence API Routes
Exposes the self-learning VulnAIEngine (Knowledge Base, ML Anomaly Detector,
Adaptive Pattern Learner, and Zero-Day Heuristic Detector) via FastAPI.
"""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

# Ensure project root is on sys.path so `from ai import VulnAIEngine` works
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from ai import VulnAIEngine
from utils.logger import get_logger
from api.auth import get_user_plan, require_admin
from api.limiter import rate_limit_ai

logger = get_logger(__name__)

MAX_INPUT = 500_000
PUBLIC = [Depends(get_user_plan), Depends(rate_limit_ai)]
ADMIN = [Depends(require_admin)]

router = APIRouter(prefix="/ai", tags=["AI Vulnerability Engine"])

_ai_engine: Optional[VulnAIEngine] = None


def get_ai_engine() -> VulnAIEngine:
    """Lazy-initialize a singleton VulnAIEngine instance."""
    global _ai_engine
    if _ai_engine is None:
        data_dir = os.path.join(_PROJECT_ROOT, "ai", "data")
        _ai_engine = VulnAIEngine(data_dir=data_dir)
    return _ai_engine


class AIAnalyzeRequest(BaseModel):
    code: Optional[str] = Field(None, max_length=MAX_INPUT)
    url: Optional[str] = None
    headers: Optional[Dict[str, str]] = None
    js_bundles: Optional[List[str]] = None
    config: Optional[str] = None
    dependencies: Optional[Any] = None
    scan_type: str = "code"


class AIPredictRequest(BaseModel):
    code: str = Field(..., max_length=MAX_INPUT)


class AILearnRequest(BaseModel):
    code: Optional[str] = None
    url: Optional[str] = None
    headers: Optional[Dict[str, str]] = None
    config: Optional[str] = None
    findings: List[Dict[str, Any]]


@router.post("/analyze", dependencies=PUBLIC)
async def ai_full_analyze(payload: AIAnalyzeRequest):
    """
    Run the full AI/ML vulnerability intelligence pipeline:
    1. Knowledge Base signature + CVE/CWE matching
    2. ML Isolation Forest anomaly detection & Naive Bayes classification
    3. Adaptive Pattern Learner matching
    4. Zero-Day taint-flow, entropy, obfuscation, and supply-chain analysis
    """
    if not any([payload.code, payload.url, payload.headers, payload.js_bundles, payload.config, payload.dependencies]):
        raise HTTPException(status_code=400, detail="Provide at least one of: code, url, headers, js_bundles, config, dependencies")

    engine = get_ai_engine()
    result = await engine.full_analysis(
        code=payload.code,
        url=payload.url,
        headers=payload.headers,
        js_bundles=payload.js_bundles,
        config=payload.config,
        dependencies=payload.dependencies,
        scan_type=payload.scan_type,
    )
    return result


@router.post("/predict", dependencies=PUBLIC)
async def ai_predict(payload: AIPredictRequest):
    """Fast ML + learned-pattern vulnerability prediction on a code snippet."""
    engine = get_ai_engine()
    predictions = await engine.predict_vulnerabilities(payload.code)
    return {"total": len(predictions), "predictions": predictions}


@router.get("/intel", dependencies=PUBLIC)
async def ai_vuln_intel(q: str = Query(..., min_length=2), top_k: int = Query(10, ge=1, le=50)):
    """Semantic TF-IDF search across the vulnerability knowledge base."""
    engine = get_ai_engine()
    return await engine.get_vulnerability_intel(q, top_k=top_k)


@router.post("/learn", dependencies=ADMIN)
async def ai_learn(payload: AILearnRequest):
    """Feed confirmed findings or false positives back into all AI/ML engines."""
    engine = get_ai_engine()
    result = await engine.learn_from_scan_result(payload.model_dump())
    return {"status": "learned", "details": result}


@router.post("/retrain", dependencies=ADMIN)
async def ai_retrain():
    """Retrain ML models and prune weak learned patterns."""
    engine = get_ai_engine()
    result = await engine.retrain_models()
    return {"status": "retrained", "details": result}


@router.get("/stats", dependencies=PUBLIC)
async def ai_engine_stats():
    """Return live statistics for Knowledge Base, ML Engine, Pattern Learner, and Zero-Day Detector."""
    engine = get_ai_engine()
    return engine.get_engine_stats()
