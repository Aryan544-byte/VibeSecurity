from fastapi import APIRouter, HTTPException, Request, Depends
from api.limiter import limiter
from api.auth import get_user_plan
from api.schemas import ScanRequest, ScanResponse, CodeScanRequest
from scanner.url_scanner import run_url_scan
from scanner.rls_analyzer import analyze_rls_policies
from scanner.firebase_analyzer import analyze_firebase_rules
from scanner.schema_analyzer import analyze_schema
from scanner.code_analyzer import analyze_api_route
from scanner.env_analyzer import analyze_env_names
from scanner.ai_analyzer import analyze_finding_with_ai, check_ai_available
from utils.logger import get_logger
from utils.helpers import is_valid_url, clean_url

logger = get_logger(__name__)

router = APIRouter()

def get_scan_limit(req: Request) -> str:
    plan = getattr(req.state, "user_plan", "free")
    if plan in ["pro", "enterprise"]:
        return "10000/minute"
    return "2/minute"
    
def get_ai_limit(req: Request) -> str:
    plan = getattr(req.state, "user_plan", "free")
    if plan in ["pro", "enterprise"]:
        return "10000/minute"
    return "10/minute"


@router.post("/scan/url", response_model=ScanResponse, dependencies=[Depends(get_user_plan)])
@limiter.limit(get_scan_limit)
async def scan_url(request: Request, payload: ScanRequest):
    """
    Main scan endpoint.
    Accepts a URL and returns full security audit results.
    """
    url = clean_url(payload.url)

    if not is_valid_url(url):
        raise HTTPException(
            status_code=400,
            detail="Invalid URL. Please provide a valid http or https URL."
        )

    logger.info(f"Scan requested for: {url}")

    try:
        result = await run_url_scan(url)
        return result
    except Exception as e:
        logger.error(f"Scan failed for {url}: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Scan failed: {str(e)}"
        )


@router.get("/scan/{scan_id}")
async def get_scan_result(scan_id: str):
    """
    Placeholder for fetching saved scan results.
    Will connect to Supabase in Phase 5.
    """
    return {
        "message": "Scan history will be available in Phase 5 after auth is added.",
        "scan_id": scan_id
    }


@router.get("/health")
async def health_check():
    return {
        "status": "ok",
        "phase": 1,
        "message": "VibeGuard scanner is running"
    }




@router.post("/scan/code", dependencies=[Depends(get_user_plan)])
@limiter.limit(get_scan_limit)
async def scan_code(request: Request, payload: CodeScanRequest):
    """
    Code and schema paste analyzer.
    Accepts multiple code inputs and returns security findings.
    """
    import uuid, time
    start_time = time.monotonic()
    all_findings = []

    if payload.rls_sql:
        findings = analyze_rls_policies(payload.rls_sql)
        all_findings.extend(findings)

    if payload.firebase_rules:
        findings = analyze_firebase_rules(payload.firebase_rules)
        all_findings.extend(findings)

    if payload.schema_sql:
        findings = analyze_schema(payload.schema_sql)
        all_findings.extend(findings)

    if payload.api_route_code:
        findings = analyze_api_route(payload.api_route_code)
        all_findings.extend(findings)

    if payload.env_var_names:
        findings = analyze_env_names(payload.env_var_names)
        all_findings.extend(findings)

    risk_score = _calculate_score(all_findings)
    duration = round(time.monotonic() - start_time, 2)

    # Normalize findings to match ScanResult type expected by frontend
    normalized = []
    for f in all_findings:
        normalized.append({
            "id": f.get("id", "finding"),
            "title": f.get("name", f.get("title", "Finding")),
            "severity": f.get("severity", "info"),
            "category": f.get("category", "General"),
            "technical_detail": f.get("technical", f.get("technical_detail", "")),
            "business_impact": f.get("business", f.get("business_impact", "")),
            "evidence": f.get("evidence"),
            "fix_available": bool(f.get("fix")),
            "fix_code": f.get("fix", f.get("fix_code")),
        })

    return {
        "scan_id": str(uuid.uuid4()),
        "status": "complete",
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "findings": normalized,
        "total_critical": sum(1 for f in normalized if f["severity"] == "critical"),
        "total_high": sum(1 for f in normalized if f["severity"] == "high"),
        "total_medium": sum(1 for f in normalized if f["severity"] == "medium"),
        "total_low": sum(1 for f in normalized if f["severity"] == "low"),
        "scan_duration_seconds": duration,
        "js_bundles_scanned": 0,
        "endpoints_discovered": 0,
    }


def _calculate_score(findings):
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
    return min(sum(weights.get(f.get("severity", "info"), 0) for f in findings), 100)


def _risk_level(score):
    if score >= 75: return "critical"
    elif score >= 50: return "high"
    elif score >= 25: return "medium"
    elif score > 0: return "low"
    return "clean"


   

@router.post("/scan/ai-enhance", dependencies=[Depends(get_user_plan)])
@limiter.limit(get_ai_limit)
async def ai_enhance_findings(request: Request, payload: dict):
    """
    Take existing findings and enhance them with AI analysis.
    Pro tier feature — adds fix code and deeper reasoning.
    """
    findings = payload.get("findings", [])
    code_context = payload.get("code_context", "")

    if not findings:
        raise HTTPException(status_code=400, detail="No findings provided")

    # Check AI is configured
    ai_ready = await check_ai_available()
    if not ai_ready:
        raise HTTPException(
            status_code=503,
            detail="AI service unavailable. Make sure GROQ_API_KEY is configured."
        )

    # Only enhance critical and high findings with AI
    # Medium/low use regex-generated fixes — saves time
    enhanced = []
    for finding in findings:
        if finding.get("severity") in ["critical", "high"]:
            enhanced_finding = await analyze_finding_with_ai(
                finding, code_context
            )
            enhanced.append(enhanced_finding)
        else:
            enhanced.append(finding)

    return {
        "status": "complete",
        "findings": enhanced,
        "ai_enhanced_count": sum(
            1 for f in enhanced
            if f.get("fix_available")
        )
    }


@router.get("/ai/status")
async def ai_status():
    """Check if AI model is configured and ready."""
    available = await check_ai_available()
    return {
        "ai_available": available,
        "model": "llama3-8b-8192",
        "status": "ready" if available else "offline (Missing API Key)"
    }

@router.post("/scan/full", dependencies=[Depends(get_user_plan)])
@limiter.limit(get_scan_limit)
async def full_scan(request: Request, payload: ScanRequest):
    """
    Complete scan — URL scan + automatic AI enhancement.
    One call, full results.
    """
    # Step 1 — run URL scan
    url_result = await run_url_scan(payload.url)

    if url_result.get("status") == "failed":
        raise HTTPException(status_code=400, detail=url_result.get("error"))

    # Step 2 — check if AI is available
    ai_ready = await check_ai_available()

    if not ai_ready:
        # Return URL scan results without AI if Groq is off
        url_result["ai_enhanced"] = False
        url_result["ai_note"] = "Groq AI disabled — configure GROQ_API_KEY for AI fixes"
        return url_result

    # Step 3 — enhance only critical + high findings with AI
    enhanced_findings = []
    js_content = ""

    for finding in url_result.get("findings", []):
        if finding.get("severity") in ["critical", "high"]:
            enhanced = await analyze_finding_with_ai(
                finding,
                code_context=finding.get("evidence", "")
            )
            enhanced_findings.append(enhanced)
        else:
            enhanced_findings.append(finding)

    # Step 4 — return combined result
    url_result["findings"] = enhanced_findings
    url_result["ai_enhanced"] = True
    url_result["ai_enhanced_count"] = sum(
        1 for f in enhanced_findings if f.get("fix_available")
    )

    return url_result