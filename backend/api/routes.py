import ast
import asyncio
import os
import httpx
from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel, Field
from api.limiter import rate_limit_scan, rate_limit_email
from scanner.repo_scanner import RepoScanError, scan_repo
from scanner.opengrep import analyze_files, is_supported_code, superseded
from scanner.ai_discovery import discover, redact_text
from scanner import code_model
from api.auth import get_user_plan, require_user
from api.ownership import audit_active_scan, find_proof
from api.schemas import ScanRequest, ScanResponse, CodeScanRequest
from scanner.url_scanner import run_url_scan
from scanner.rls_analyzer import analyze_rls_policies
from scanner.firebase_analyzer import analyze_firebase_rules
from scanner.schema_analyzer import analyze_schema
from scanner.code_analyzer import analyze_api_route
from scanner.python_ast_checker import analyze_python_ast
from scanner.env_analyzer import analyze_env_names
from scanner.ai_analyzer import (
    analyze_finding_with_ai,
    check_ai_available,
    get_active_ai_model,
    get_ai_provider,
    verify_suspected_findings,
    MODEL as AI_FIX_MODEL,
)
from utils.logger import get_logger
from utils.helpers import is_valid_url, clean_url
from utils.net_guard import is_public_url_async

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


async def run_authorised_scan(request: Request, url: str, ai_review: bool = False) -> dict:
    """Active tests only for a signed-in user who has proven control of the site."""
    user, method = None, None
    try:
        user = await require_user(request)
    except HTTPException:
        pass  # anonymous visitors get the passive scan
    if user:
        method = await find_proof(user["id"], url)
    if method:
        audit_active_scan(user["id"], url, method)
    if ai_review:
        async def review(files, flagged):
            return await run_ai_review(request, files, flagged)
        return await run_url_scan(url, active=bool(method), review=review)
    return await run_url_scan(url, active=bool(method))


async def run_ai_review(request: Request, files: dict, flagged: list = None) -> dict:
    """Only on request, and only for a signed-in user: code leaves this server."""
    try:
        await require_user(request)
    except HTTPException:
        return {"status": "sign_in_required", "findings": []}
    return await discover(files, flagged=flagged)


@router.post("/scan/url", response_model=ScanResponse, dependencies=[Depends(get_user_plan), Depends(rate_limit_scan)])
async def scan_url(request: Request, payload: ScanRequest):
    """
    Main scan endpoint.
    Accepts a URL and returns full security audit results.
    """
    url = clean_url(payload.url)

    if not is_valid_url(url) or not await is_public_url_async(url):
        raise HTTPException(
            status_code=400,
            detail="Invalid URL. Please provide a public http or https URL."
        )

    logger.info(f"Scan requested for: {url}")

    try:
        result = await run_authorised_scan(request, url, ai_review=payload.ai_review)
        return result
    except Exception as e:
        logger.error(f"Scan failed for {url}: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Scan failed: {str(e)}"
        )


@router.get("/health")
async def health_check():
    return {
        "status": "ok",
        "message": "Vibe Security scanner is running"
    }




@router.post("/scan/code", dependencies=[Depends(get_user_plan), Depends(rate_limit_scan)])
async def scan_code(request: Request, payload: CodeScanRequest):
    """
    Code and schema paste analyzer.
    Accepts multiple code inputs and returns security findings.
    """
    import uuid, time
    start_time = time.monotonic()
    all_findings = []
    analyser_read_code = False
    model = None

    if payload.rls_sql:
        findings = analyze_rls_policies(payload.rls_sql)
        all_findings.extend(findings)

    if payload.firebase_rules:
        findings = analyze_firebase_rules(payload.firebase_rules)
        all_findings.extend(findings)

    if payload.schema_sql:
        findings = analyze_schema(payload.schema_sql)
        all_findings.extend(findings)

    deep_status = None
    if payload.api_route_code:
        findings = analyze_api_route(payload.api_route_code)

        # The language is not known: parse it as TypeScript and as Python
        deep = await asyncio.to_thread(
            analyze_files, {"snippet.ts": payload.api_route_code, "snippet.py": payload.api_route_code})
        analyser_read_code = deep["status"] == "ok" and is_supported_code(payload.api_route_code)
        deep_status = deep["status"]
        if deep_status == "ok" and (not analyser_read_code or not deep.get("analysed")):
            deep_status = "unavailable"
        if analyser_read_code:
            findings = [f for f in findings if not superseded(f)]
        all_findings.extend(findings)
        all_findings.extend(deep["findings"])
        # Keep local secure-default policy feedback consistent with the CLI.
        python_result = analyze_python_ast(payload.api_route_code)
        for item in python_result["findings"]:
            if item["id"] in {"py_cookie_secure", "py_legacy_digest", "py_token_rng"}:
                all_findings.append({**item, "evidence": f"Python line {item['line']}"})

    if payload.env_var_names:
        findings = analyze_env_names(payload.env_var_names)
        all_findings.extend(findings)

    # Run AI/ML + Zero-Day + Learned Pattern analysis on submitted code/config
    combined_code = "\n\n".join(
        part for part in [
            payload.api_route_code,
            payload.schema_sql,
            payload.rls_sql,
            payload.firebase_rules,
        ] if part
    )
    if combined_code.strip() or payload.env_var_names:
        try:
            from api.ai_routes import get_ai_engine
            ai_engine = get_ai_engine()
            ai_res = await ai_engine.full_analysis(
                code=combined_code or None,
                config=payload.env_var_names,
                scan_type="code",
                rule_findings=all_findings,
                opengrep_findings=deep.get("findings") if payload.api_route_code else None,
            )
            existing_ids = {f.get("id") for f in all_findings}
            # SQL and rules files are not read by the analyser, so keep everything for them
            only_code = not (payload.schema_sql or payload.rls_sql or payload.firebase_rules)
            for af in ai_res.get("findings", []):
                if analyser_read_code and only_code and superseded(af):
                    continue
                if af.get("id") not in existing_ids:
                    all_findings.append({
                        "id": af.get("id", "ai_finding"),
                        "name": af.get("title", "AI/ML Finding"),
                        "severity": af.get("severity", "medium"),
                        "category": af.get("category", "AI Detection"),
                        "technical": af.get("technical_detail") or af.get("description", ""),
                        "business": af.get("business_impact") or af.get("remediation", ""),
                        "evidence": af.get("evidence"),
                        "fix": af.get("remediation"),
                    })
                    existing_ids.add(af.get("id"))
        except Exception as ai_exc:
            logger.warning(f"AI code scan step skipped: {ai_exc}")

    flagged = []
    if payload.api_route_code and is_supported_code(payload.api_route_code):
        # Pasted code has no file name: Python if it parses as Python
        try:
            ast.parse(payload.api_route_code)
            name = "code.py"
        except (SyntaxError, ValueError, RecursionError):
            name = "code.ts"
        model = await asyncio.to_thread(code_model.review, {name: payload.api_route_code})
        for finding in model["findings"]:
            all_findings.append({**finding, "evidence": redact_text(finding["evidence"])})
        # the AI review calls this file "code"
        flagged = [{**f, "file": "code"} for f in model["flagged"]]

    review = None
    if payload.ai_review:
        files = {name: text for name, text in (
            ("code", payload.api_route_code), ("schema.sql", payload.schema_sql),
            ("policies.sql", payload.rls_sql), ("firebase.rules", payload.firebase_rules)) if text}
        review = await run_ai_review(request, files, flagged)
        all_findings.extend(review["findings"])

    # Success messages are UI hints, never findings or risk points.
    all_findings = [item for item in all_findings if not str(item.get("id", "")).endswith("_looks_ok")]
    all_findings, fp_meta = await verify_suspected_findings(
        all_findings,
        code_sources={"code": payload.api_route_code or combined_code} if (payload.api_route_code or combined_code) else None,
        target_url="code-scan",
    )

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
            "ai_reasoning": f.get("ai_reasoning"),
            "ai_false_positive": f.get("ai_false_positive"),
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
        "ai_review": review["status"] if review else None,
        "deep_analysis": deep_status,
        "code_model": model["status"] if model else None,
        "ai_fp_filtered": fp_meta.get("suppressed", 0) + fp_meta.get("downgraded", 0),
    }


def _calculate_score(findings):
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
    # experimental model hints never change the score
    findings = [f for f in findings if not str(f.get("id", "")).startswith("model_hint")]
    return min(sum(weights.get(f.get("severity", "info"), 0) for f in findings), 100)


def _risk_level(score):
    if score >= 75: return "critical"
    elif score >= 50: return "high"
    elif score >= 25: return "medium"
    elif score > 0: return "low"
    return "clean"


   

@router.post("/scan/ai-enhance", dependencies=[Depends(get_user_plan), Depends(rate_limit_scan)])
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
    """Check if AI model / verifier is configured and ready."""
    available = await check_ai_available()
    provider = get_ai_provider()
    return {
        "ai_available": available,
        "provider": provider,
        "model": get_active_ai_model() if available else AI_FIX_MODEL,
        "code_model_remote_configured": bool(os.getenv("MODEL_SERVICE_URL")),
        "status": f"ready ({provider})" if available else "offline (Missing API Key / Ollama)",
    }


class RepoScanRequest(BaseModel):
    repo: str = Field(..., max_length=200)
    ai_review: bool = False  # sends code excerpts to Groq


@router.post("/scan/repo", dependencies=[Depends(get_user_plan), Depends(rate_limit_scan)])
async def scan_repository(request: Request, payload: RepoScanRequest):
    """Run the code rules over a public GitHub repository."""
    try:
        review = None
        if payload.ai_review:
            async def review(files, flagged):
                return await run_ai_review(request, files, flagged)
        return await scan_repo(payload.repo, review=review)
    except RepoScanError as e:
        raise HTTPException(status_code=e.status, detail=str(e))
    except httpx.HTTPError as e:
        logger.error(f"Repository scan failed: {e}")
        raise HTTPException(status_code=502, detail="GitHub could not be reached")


@router.post("/scan/full", dependencies=[Depends(get_user_plan), Depends(rate_limit_scan)])
async def full_scan(request: Request, payload: ScanRequest):
    """
    Complete scan — URL scan + automatic AI enhancement.
    One call, full results.
    """
    # Step 1 — run URL scan
    url_result = await run_authorised_scan(request, clean_url(payload.url), ai_review=payload.ai_review)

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

from utils.mailer import send_resend_email
class AlertEmailPayload(BaseModel):
    threat: str = Field("", max_length=500)
    repo: str = Field("your repository", max_length=200)
    committer: str = Field("unknown_user", max_length=100)
    branch: str = Field("main", max_length=200)
    is_malicious: bool = True

@router.post("/alerts/send-email", dependencies=[Depends(rate_limit_email)])
async def send_alert_email_route(payload: AlertEmailPayload, user: dict = Depends(require_user)):
    """Send an alert to the signed-in user's own address only."""
    if not user.get("email"):
        raise HTTPException(status_code=400, detail="Account has no email address")
    result = await send_resend_email(to_email=user["email"], **payload.model_dump())
    if not result.get("success"):
        raise HTTPException(status_code=502, detail="Failed to send email")
    return result
