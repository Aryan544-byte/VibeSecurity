import asyncio
import os
import time
import uuid
from typing import Dict, Any, List, Optional, Tuple

from scanner.bundle_fetcher import fetch_bundles
from scanner.secret_scanner import scan_for_secrets
from scanner.header_auditor import audit_headers, check_script_integrity
from scanner.endpoint_discovery import discover_endpoints, generate_endpoint_findings
from scanner.rate_prober import probe_auth_rate_limit, probe_rate_limits
from scanner.supabase_rls_tester import run_rls_scan
from scanner.active_prober import run_active_probes, run_passive_probes
from scanner.cloud_storage_tester import audit_cloud_storage
from scanner.vulnerability_scanner import run_passive_checks, run_vulnerability_scans
from scanner.sca_scanner import run_sca_scan
from scanner.js_source_analyzer import run_website_source_analysis
from scanner import code_model, verification
from scanner.ai_discovery import redact_text
from utils.logger import get_logger
from utils.net_guard import is_public_url_async
from utils.helpers import calculate_risk_score, clean_url, is_valid_url
from scanner.ai_analyzer import (
    _extract_snippet_for_finding,
    check_ai_available,
    verify_suspected_findings,
)

logger = get_logger(__name__)

_VENDOR_SCRIPT_HOSTS = (
    "googlesyndication.com",
    "doubleclick.net",
    "googletagmanager.com",
    "google-analytics.com",
    "connect.facebook.net",
    "static.cloudflareinsights.com",
    "cdn.segment.com",
    "js.intercomcdn.com",
    "widget.intercom.io",
    "browser.sentry-cdn.com",
    "cdn.mxpnl.com",
    "static.hotjar.com",
    "clarity.ms",
)
_HYBRID_FP_SKIP_CATEGORIES = frozenset({
    "Exposed API Key",
    "Exposed Credential",
    "Exposed Webhook",
    "Missing Security Header",
    "Weak Security Policy",
})
# Header checks already performed accurately (and marked OBSERVED) by header_auditor;
# prevent KB regexes / ML header anomalies from double-counting or false-firing on headers.
_REDUNDANT_AI_HEADER_IDS = frozenset({
    "KB-MISC-008",
    "KB-MISC-009",
    "KB-MISC-010",
    "KB-MISC-011",
    "KB-CLICK-001",
    "ml_feature_anomaly_cors_wildcard",
})
_hybrid_meta_instance = None
_hybrid_meta_attempted = False


def _get_hybrid_meta():
    """Lazy-load HybridMetaClassifier once; returns None if unavailable."""
    global _hybrid_meta_instance, _hybrid_meta_attempted
    if _hybrid_meta_attempted:
        return _hybrid_meta_instance
    _hybrid_meta_attempted = True
    try:
        from ai.hybrid_meta import HybridMetaClassifier

        clf = HybridMetaClassifier()
        _hybrid_meta_instance = clf if clf.is_available else None
    except Exception as exc:
        logger.debug(f"HybridMetaClassifier unavailable for URL scanner: {exc}")
        _hybrid_meta_instance = None
    return _hybrid_meta_instance


def _is_vendor_script_finding(finding: Dict[str, Any]) -> bool:
    """Return True when a suspected JS finding originates from a known vendor/analytics URL."""
    haystack = f"{finding.get('location') or ''} {finding.get('evidence') or ''}".lower()
    return any(host in haystack for host in _VENDOR_SCRIPT_HOSTS)


def _filter_url_false_positives(
    findings: List[Dict[str, Any]],
    model_sources: Optional[Dict[str, str]] = None,
    response_headers: Optional[Dict[str, str]] = None,
    hybrid_clf=None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Downgrade suspected URL/JS false positives using:
    1) Known third-party vendor/analytics script filtering.
    2) HybridMetaClassifier (LightGBM/XGBoost/CatBoost/FT-Transformer) on readable scripts.
    Never modifies 'proven'/'observed' findings, exposed secrets, or non-vendor criticals.
    """
    stats = {"vendor_downgraded": 0, "ml_downgraded": 0}
    if os.getenv("ML_FP_FILTER", "1") == "0" or not findings:
        return findings, stats

    clf = hybrid_clf if hybrid_clf is not None else (_get_hybrid_meta() if model_sources else None)
    use_transformer = os.getenv("HYBRID_URL_USE_TRANSFORMER", "0") == "1"

    for f in findings:
        verif = f.get("verification", verification.SUSPECTED)
        if verif in (verification.PROVEN, verification.OBSERVED):
            continue
        fid = str(f.get("id", ""))
        cat = str(f.get("category", ""))
        sev = str(f.get("severity", "info")).lower()
        if fid.startswith(("model_hint", "ai_suspected:")) or cat in _HYBRID_FP_SKIP_CATEGORIES:
            continue
        if sev not in ("critical", "high", "medium"):
            continue

        if _is_vendor_script_finding(f):
            f["severity"] = "info"
            f["ai_false_positive"] = True
            f["ai_reasoning"] = "Downgraded: heuristic match inside third-party vendor/analytics script."
            stats["vendor_downgraded"] += 1
            continue

        if sev == "critical" or clf is None or not model_sources:
            continue

        snippet = _extract_snippet_for_finding(f, model_sources)
        if len(snippet) < 60:
            continue

        try:
            res = clf.classify(
                code=snippet,
                headers=response_headers,
                rule_findings=[f],
                use_transformer=use_transformer,
            )
        except Exception as exc:
            logger.debug(f"HybridMetaClassifier check skipped for {fid}: {exc}")
            continue

        if res.get("available") and float(res.get("vulnerability_probability", 1.0)) < 0.25:
            p_vuln = float(res["vulnerability_probability"])
            f["severity"] = "info"
            f["ai_false_positive"] = True
            f["ai_reasoning"] = f"Downgraded by Hybrid ML ({res.get('track', 'tabular')} p_vuln={p_vuln:.2f} < 0.25)."
            stats["ml_downgraded"] += 1

    return findings, stats


async def run_url_scan(url: str, active: bool = False, review=None) -> Dict[str, Any]:
    """
    Master scan orchestrator.
    Passive checks read only what any visitor's browser loads. Active checks
    send probes and must only be requested after proof of ownership.
    """
    start_time = time.monotonic()
    url = clean_url(url)

    if not is_valid_url(url) or not await is_public_url_async(url):
        return {
            "error": "Invalid URL provided",
            "scan_id": str(uuid.uuid4()),
            "status": "failed",
        }

    logger.info(f"Starting full scan of {url}")

    scan_id = str(uuid.uuid4())
    all_findings = []

    # ── Step 1: Fetch JS bundles via Playwright ───────────────────────────────
    logger.info("Step 1/6 — Fetching JS bundles")
    bundle_data = await fetch_bundles(url)

    if bundle_data.get("error"):
        logger.warning(f"Bundle fetch error: {bundle_data['error']}")

    js_content = bundle_data.get("js_content", "")
    bundle_urls = bundle_data.get("bundle_urls", [])
    response_headers = bundle_data.get("response_headers", {})

    # ── Step 2: Scan for exposed secrets ─────────────────────────────────────
    logger.info("Step 2/6 — Scanning for exposed secrets")
    secret_findings_raw = scan_for_secrets(js_content, url)

    for f in secret_findings_raw:
        all_findings.append(_format_finding(
            verification_level=verification.OBSERVED,
            id=f["pattern_id"],
            title=f["name"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical"],
            business=f["business"],
            location=f.get("location"),
            evidence=f.get("evidence"),
        ))

    # ── Step 2.5: Deep Source-Code & HTML/Source-Map Analysis ─────────────────
    logger.info("Step 2.5 — Running deep website source-code analysis (HTML, JS, inline & exposed source maps)")
    source_analysis = await run_website_source_analysis(url, bundle_data, active=active)
    existing_ids = {f.get("id") for f in all_findings}
    for f in source_analysis.get("findings", []):
        if f.get("id") not in existing_ids:
            all_findings.append(_format_finding(
                id=f["id"],
                title=f["title"],
                severity=f["severity"],
                category=f["category"],
                technical=f["technical_detail"],
                business=f["business_impact"],
                location=f.get("location"),
                evidence=f.get("evidence"),
                fix_available=f.get("fix_available", False),
                fix_code=f.get("fix_code"),
            ))
            existing_ids.add(f.get("id"))

    # ── Step 2.6: Experimental Code Model & Optional LLM Source Review ────────
    # Runs on recovered source-map files & unminified scripts when available;
    # immediately returns "unavailable" with zero delay if model/PC is offline.
    model_sources: Dict[str, str] = {}
    for vpath, src_text in (source_analysis.get("recovered_sources") or {}).items():
        clean_name = vpath.split("::", 1)[-1]
        model_sources[clean_name] = src_text
    for sname, stext in (source_analysis.get("readable_scripts") or {}).items():
        model_sources.setdefault(sname, stext)

    model_res: Dict[str, Any] = {"status": "nothing_to_review", "findings": [], "flagged": []}
    if model_sources:
        try:
            model_res = await asyncio.to_thread(code_model.review, model_sources)
            for mf in model_res.get("findings", []):
                if mf.get("id") not in existing_ids:
                    all_findings.append(_format_finding(
                        verification_level=verification.SUSPECTED,
                        id=mf["id"],
                        title=mf.get("name", "[Experimental model] Hint"),
                        severity=mf.get("severity", "info"),
                        category=mf.get("category", "Experimental model hint"),
                        technical=mf.get("technical", ""),
                        business=mf.get("business", ""),
                        location=mf.get("file"),
                        evidence=mf.get("evidence"),
                    ))
                    existing_ids.add(mf.get("id"))
        except Exception as cm_exc:
            logger.debug(f"Code model website step skipped: {cm_exc}")

    ai_rev = None
    if review and model_sources:
        try:
            ai_rev = await review(model_sources, model_res.get("flagged"))
            for rf in ai_rev.get("findings", []):
                if rf.get("id") not in existing_ids:
                    all_findings.append(_format_finding(
                        verification_level=verification.SUSPECTED,
                        id=rf["id"],
                        title=rf.get("name", "[Suspected] AI Finding"),
                        severity=rf.get("severity", "medium"),
                        category=rf.get("category", "AI review"),
                        technical=rf.get("technical", ""),
                        business=rf.get("business", ""),
                        location=rf.get("file"),
                        evidence=rf.get("evidence"),
                        fix_available=bool(rf.get("fix")),
                        fix_code=rf.get("fix"),
                    ))
                    existing_ids.add(rf.get("id"))
        except Exception as rev_exc:
            logger.warning(f"Optional website LLM review skipped: {rev_exc}")

    # ── Step 3: Audit HTTP headers ────────────────────────────────────────────
    logger.info("Step 3/6 — Auditing HTTP headers")
    header_findings_raw = audit_headers(response_headers, url)
    header_findings_raw += check_script_integrity(
        bundle_data.get("html_content", ""), bundle_data.get("final_url") or url)

    for f in header_findings_raw:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["name"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical"],
            business=f["business"],
            evidence=f.get("evidence"),
            fix_available=bool(f.get("fix")),
            fix_code=f.get("fix"),
        ))

    # ── Step 4: Discover endpoints ────────────────────────────────────────────
    logger.info("Step 4/6 — Discovering API endpoints")
    endpoint_data = discover_endpoints(js_content)
    endpoint_findings_raw = generate_endpoint_findings(endpoint_data, url)

    for f in endpoint_findings_raw:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["name"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical"],
            business=f["business"],
            evidence=f.get("evidence"),
        ))

    # ── Step 5: Probe rate limits ─────────────────────────────────────────────
    logger.info("Step 5/6 — Probing rate limits")
    api_routes = endpoint_data.get("api_routes", [])
    rate_findings_raw = await probe_rate_limits(
        [r for r in api_routes if r.startswith("/")], url) if active else []
    if active:
        rate_findings_raw += await probe_auth_rate_limit(url)

    for f in rate_findings_raw:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["name"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical"],
            business=f["business"],
            evidence=f.get("evidence"),
            fix_available=bool(f.get("fix")),
            fix_code=f.get("fix"),
        ))

    # ── Step 6: RLS test with Supabase anon key ───────────────────────────────
    logger.info("Step 6/8 — Testing Supabase RLS with anon key")
    supabase_tables = endpoint_data.get("supabase_tables", [])
    rls_result = await run_rls_scan(js_content, supabase_tables) if active else {}

    for f in rls_result.get("findings", []):
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["name"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical"],
            business=f["business"],
            evidence=f.get("evidence"),
            fix_available=bool(f.get("fix")),
            fix_code=f.get("fix"),
        ))

    # ── Step 7: Active Network Probing ────────────────────────────────────────
    logger.info("Step 7/8 — Running active network probes (Source Maps, CORS, GraphQL, Paths)")
    endpoints_to_test = endpoint_data.get("api_routes", [])
    active_findings = (await run_active_probes(url, bundle_urls, endpoints_to_test) if active
                       else await run_passive_probes(url, bundle_urls))
    for f in active_findings:
        all_findings.append(_format_finding(
            verification_level=verification.PROVEN if f.get("proof") else None,
            id=f["id"],
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical_detail"],
            business=f["business_impact"],
            location=f.get("location"),
            evidence=f.get("evidence"),
        ))

    # ── Step 8: Cloud Storage Exposure Tests ──────────────────────────────────
    logger.info("Step 8/8 — Testing cloud storage bucket access")
    storage_findings = await audit_cloud_storage(js_content) if active else []
    for f in storage_findings:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical_detail"],
            business=f["business_impact"],
            location=f.get("location"),
            evidence=f.get("evidence"),
        ))

    # ── Step 9: Advanced Vulnerability Scans ─────────────────────────────────
    logger.info("Step 9/10 — Running advanced vulnerability checks (CVE-2025-29927, SSRF, Enumeration, JWT, CSP...)")
    vuln_findings = (await run_vulnerability_scans(url, js_content, response_headers) if active
                     else await run_passive_checks(url, js_content, response_headers))
    for f in vuln_findings:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical_detail"],
            business=f["business_impact"],
            location=f.get("location"),
            evidence=f.get("evidence"),
            fix_available=f.get("fix_available", False),
            fix_code=f.get("fix_code"),
        ))

    # ── Step 10: SCA — Package CVE check + S3 Bucket Scan ────────────────────
    logger.info("Step 10/11 — SCA: package.json CVE scan (OSV.dev) + AWS S3 bucket testing")
    sca_findings = await run_sca_scan(js_content, url) if active else []
    for f in sca_findings:
        all_findings.append(_format_finding(
            id=f["id"],
            title=f["title"],
            severity=f["severity"],
            category=f["category"],
            technical=f["technical_detail"],
            business=f["business_impact"],
            location=f.get("location"),
            evidence=f.get("evidence"),
            fix_available=f.get("fix_available", False),
            fix_code=f.get("fix_code"),
        ))

    # ── Step 11: AI/ML & Zero-Day Intelligence Scan ─────────
    try:
        logger.info("Step 11/11 — Running AI/ML & Zero-Day Vulnerability Intelligence Engine")
        from api.ai_routes import get_ai_engine
        ai_engine = get_ai_engine()
        # Only feed unminified/recovered source code or readable scripts into code-level AI rules;
        # raw minified production bundles still go via js_bundles for obfuscation/entropy checks.
        readable_parts = list((source_analysis.get("recovered_sources") or {}).values()) + list(
            (source_analysis.get("readable_scripts") or {}).values()
        )
        readable_code = "\n".join(readable_parts)[:150000] if readable_parts else None
        ai_bundles = [c[:150000] for c in (bundle_data.get("bundle_contents") or []) if c] or (
            [js_content[:150000]] if js_content else None
        )
        ai_result = await ai_engine.full_analysis(
            code=readable_code,
            url=url,
            headers=response_headers,
            js_bundles=ai_bundles,
            scan_type="web",
            rule_findings=all_findings,
        )
        existing_ids = {f.get("id") for f in all_findings}
        for af in ai_result.get("findings", []):
            af_id = af.get("id", "ai_finding")
            if af_id in existing_ids or af_id in _REDUNDANT_AI_HEADER_IDS:
                continue
            all_findings.append(_format_finding(
                id=af_id,
                title=af.get("title", "AI/ML Finding"),
                severity=af.get("severity", "medium"),
                category=af.get("category", "AI Detection"),
                technical=af.get("technical_detail") or af.get("description", ""),
                business=af.get("business_impact") or af.get("remediation", "Review and remediate this AI-detected vulnerability."),
                location=af.get("location") or url,
                evidence=af.get("evidence"),
            ))
            existing_ids.add(af_id)
    except Exception as ai_exc:
        logger.warning(f"AI/ML engine step skipped due to error: {ai_exc}")

    # ── Step 11.5: Vendor-Script & Hybrid ML False-Positive Filter ──────────
    ml_fp_meta = {"vendor_downgraded": 0, "ml_downgraded": 0}
    try:
        all_findings, ml_fp_meta = await asyncio.to_thread(
            _filter_url_false_positives,
            all_findings,
            model_sources or None,
            response_headers,
        )
    except Exception as ml_fp_exc:
        logger.debug(f"Hybrid ML FP filter skipped: {ml_fp_exc}")

    # ── Step 12: Second-Pass LLM False-Positive Filter ──────────────────────
    # Triage suspected heuristic alerts when Groq/Ollama is configured; safe no-op otherwise.
    fp_meta: Dict[str, Any] = {"status": "unavailable", "suppressed": 0, "downgraded": 0}
    try:
        all_findings, fp_meta = await verify_suspected_findings(
            all_findings,
            code_sources=model_sources or None,
            target_url=url,
        )
    except Exception as fp_exc:
        logger.debug(f"Second-pass FP verifier skipped: {fp_exc}")

    # ── Build final result ────────────────────────────────────────────────────
    duration = round(time.monotonic() - start_time, 2)
    all_findings = verification.order(all_findings)
    risk_score = _calculate_score(all_findings)

    ml_fp_total = ml_fp_meta["vendor_downgraded"] + ml_fp_meta["ml_downgraded"]
    result = {
        "scan_id": scan_id,
        "url": url,
        "status": "complete",
        "scan_mode": "active" if active else "passive",
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "findings": all_findings,
        "total_critical": sum(1 for f in all_findings if f["severity"] == "critical"),
        "total_high": sum(1 for f in all_findings if f["severity"] == "high"),
        "total_medium": sum(1 for f in all_findings if f["severity"] == "medium"),
        "total_low": sum(1 for f in all_findings if f["severity"] == "low"),
        "scan_duration_seconds": duration,
        "js_bundles_scanned": len(bundle_urls),
        "endpoints_discovered": endpoint_data.get("total_count", 0),
        "supabase_detected": rls_result.get("supabase_found", False),
        "code_model": model_res.get("status"),
        "ai_review": ai_rev.get("status") if ai_rev else None,
        "ai_fp_filtered": fp_meta.get("suppressed", 0) + fp_meta.get("downgraded", 0) + ml_fp_total,
        "ml_fp_filtered": ml_fp_total,
    }

    # ── Check AI availability ─────────────────────────────────────────────────
    ai_ready = await check_ai_available()
    result["ai_available"] = ai_ready
    result["ai_note"] = (
        "AI verification & fix suggestions active"
        if ai_ready else
        "Configure GROQ_API_KEY or local Ollama (OLLAMA_MODEL) to enable AI verification & fixes"
    )

    logger.info(
        f"Scan complete in {duration}s — "
        f"Risk score: {risk_score} — "
        f"{result['total_critical']} critical, "
        f"{result['total_high']} high findings"
    )

    return result


def _format_finding(
    id, title, severity, category,
    technical, business, location=None, evidence=None, verification_level=None,
    fix_available=False, fix_code=None
) -> Dict[str, Any]:
    return {
        "verification": verification_level or verification.level(str(id)),
        "id": id,
        "title": title,
        "severity": severity,
        "category": category,
        "technical_detail": technical,
        "business_impact": business,
        "location": location,
        # A report never needs the secret itself
        "evidence": redact_text(evidence) if evidence else evidence,
        "fix_available": bool(fix_available),
        "fix_code": fix_code,
    }


def _calculate_score(findings: list) -> int:
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
    # Experimental model hints never alter risk score
    filtered = [f for f in findings if not str(f.get("id", "")).startswith("model_hint")]
    return min(sum(weights.get(f.get("severity", "info"), 0) for f in filtered), 100)


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    elif score >= 50:
        return "high"
    elif score >= 25:
        return "medium"
    elif score > 0:
        return "low"
    return "clean"