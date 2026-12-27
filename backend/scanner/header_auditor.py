import re
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse

from utils.logger import get_logger

logger = get_logger(__name__)


_HEADER_FIXES: Dict[str, str] = {
    "no_https": "# Redirect all HTTP traffic to HTTPS (e.g. Nginx):\nreturn 301 https://$host$request_uri;",
    "cors_wildcard": "Access-Control-Allow-Origin: https://your-frontend.example.com",
    "cors_credentials_wildcard": (
        "# Never pair '*' with credentials; echo only allowlisted origins:\n"
        "Access-Control-Allow-Origin: https://your-frontend.example.com\n"
        "Access-Control-Allow-Credentials: true\n"
        "Vary: Origin"
    ),
    "cors_credentials_missing_vary": "Vary: Origin",
    "missing_csp": "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    "missing_x_frame": "X-Frame-Options: DENY",
    "missing_content_type_options": "X-Content-Type-Options: nosniff",
    "invalid_x_content_type_options": "X-Content-Type-Options: nosniff",
    "missing_hsts": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "weak_hsts_max_age": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "server_version_leak": "# Hide server version token (e.g. Nginx):\nserver_tokens off;",
    "x_powered_by_leak": "// Express: disable X-Powered-By leakage:\napp.disable('x-powered-by');",
    "missing_permissions_policy": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    "missing_coop": "Cross-Origin-Opener-Policy: same-origin",
    "missing_frame_ancestors": "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
    "missing_sri_script": '<script src="https://cdn.example.net/lib.js" integrity="sha384-<hash>" crossorigin="anonymous"></script>',
}


def _attach_fixes(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for f in findings:
        if not f.get("fix") and f.get("id") in _HEADER_FIXES:
            f["fix"] = _HEADER_FIXES[f["id"]]
    return findings


def audit_headers(headers: Dict[str, str], url: str) -> List[Dict[str, Any]]:
    """
    Audit HTTP response headers for security misconfigurations.
    Returns list of findings.
    """
    findings = []
    headers_lower = {k.lower(): v for k, v in headers.items()}
    csp = headers_lower.get("content-security-policy", "")
    # frame-ancestors is the modern replacement for X-Frame-Options and
    # overrides it where both are supported, so it alone is enough protection.
    has_frame_ancestors = "frame-ancestors" in csp

    # ── 1. HTTPS check ────────────────────────────────────────────────────────
    if url.startswith("http://"):
        findings.append({
            "id": "no_https",
            "name": "App Not Using HTTPS",
            "severity": "critical",
            "category": "Transport Security",
            "technical": "App is served over HTTP. All data including passwords and tokens are transmitted in plaintext.",
            "business": "Every user's login credentials and personal data can be intercepted by anyone on the same network. Browsers now show 'Not Secure' warnings which destroys user trust.",
            "evidence": url,
        })

    # ── 2. CORS wildcard & credentials ──────────────────────────────────────
    cors = headers_lower.get("access-control-allow-origin", "").strip()
    allow_creds = headers_lower.get("access-control-allow-credentials", "").strip().lower() == "true"
    if cors == "*":
        findings.append({
            "id": "cors_wildcard",
            "name": "Open CORS Policy — Wildcard Origin",
            "severity": "high",
            "category": "CORS Misconfiguration",
            "technical": "Access-Control-Allow-Origin: * allows any website to make cross-origin requests to your API.",
            "business": "Any malicious website can make requests to your API on behalf of your logged-in users without their knowledge. This enables cross-site request forgery attacks.",
            "evidence": f"Access-Control-Allow-Origin: {cors}",
        })
        if allow_creds:
            findings.append({
                "id": "cors_credentials_wildcard",
                "name": "Wildcard CORS Combined With Credentials Flag",
                "severity": "critical",
                "category": "CORS Misconfiguration",
                "technical": "Server sets Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                "business": "Misconfigured credentialed CORS often indicates broken origin-validation middleware that may reflect attacker origins with cookies enabled.",
                "evidence": "Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
            })
    elif allow_creds and cors and "origin" not in headers_lower.get("vary", "").lower():
        findings.append({
            "id": "cors_credentials_missing_vary",
            "name": "Credentialed CORS Response Missing Vary: Origin Header",
            "severity": "medium",
            "category": "CORS Misconfiguration",
            "technical": "Server sends Access-Control-Allow-Origin + Access-Control-Allow-Credentials: true without 'Vary: Origin'.",
            "business": "Shared CDNs or caches may cache an authenticated CORS response for one origin and serve it to untrusted origins.",
            "evidence": f"Access-Control-Allow-Origin: {cors}; Vary: {headers_lower.get('vary', '(missing)')}",
        })

    # ── 3. Content Security Policy ───────────────────────────────────────────
    if "content-security-policy" not in headers_lower:
        findings.append({
            "id": "missing_csp",
            "name": "Missing Content Security Policy Header",
            "severity": "medium",
            "category": "Missing Security Header",
            "technical": "No Content-Security-Policy header found. CSP prevents cross-site scripting (XSS) attacks.",
            "business": "Without CSP, if an attacker finds any XSS vulnerability in your app they can inject malicious scripts that steal user data or session tokens.",
            "evidence": "Header not present",
        })

    # ── 4. X-Frame-Options ───────────────────────────────────────────────────
    # Not a bug if CSP's frame-ancestors already blocks framing (check 11 covers that case instead).
    if "x-frame-options" not in headers_lower and not has_frame_ancestors:
        findings.append({
            "id": "missing_x_frame",
            "name": "Missing X-Frame-Options Header",
            "severity": "medium",
            "category": "Missing Security Header",
            "technical": "No X-Frame-Options header. App can be embedded in iframes on any website.",
            "business": "Attackers can embed your app inside a hidden iframe on a fake website and trick users into clicking buttons they cannot see. Known as clickjacking.",
            "evidence": "Header not present",
        })

    # ── 5. X-Content-Type-Options ────────────────────────────────────────────
    if "x-content-type-options" not in headers_lower:
        findings.append({
            "id": "missing_content_type_options",
            "name": "Missing X-Content-Type-Options Header",
            "severity": "low",
            "category": "Missing Security Header",
            "technical": "No X-Content-Type-Options: nosniff header found.",
            "business": "Minor risk — browsers may misinterpret file types and execute malicious content uploaded by users.",
            "evidence": "Header not present",
        })
    elif headers_lower["x-content-type-options"].strip().lower() != "nosniff":
        findings.append({
            "id": "invalid_x_content_type_options",
            "name": "X-Content-Type-Options Header Not Set to 'nosniff'",
            "severity": "low",
            "category": "Missing Security Header",
            "technical": f"X-Content-Type-Options is '{headers_lower['x-content-type-options']}' instead of 'nosniff'.",
            "business": "Browsers ignore malformed X-Content-Type-Options values and may still sniff uploaded content as HTML or script.",
            "evidence": f"X-Content-Type-Options: {headers_lower['x-content-type-options']}",
        })

    # ── 6. Strict-Transport-Security ─────────────────────────────────────────
    if url.startswith("https://") and "strict-transport-security" not in headers_lower:
        findings.append({
            "id": "missing_hsts",
            "name": "Missing HSTS Header",
            "severity": "medium",
            "category": "Missing Security Header",
            "technical": "No Strict-Transport-Security header. Browser may allow HTTP downgrade attacks.",
            "business": "Attackers on the same network can force users onto HTTP and intercept all traffic, even if your site normally uses HTTPS.",
            "evidence": "Header not present",
        })
    elif url.startswith("https://") and "strict-transport-security" in headers_lower:
        hsts_val = headers_lower["strict-transport-security"]
        m_age = re.search(r"max-age\s*=\s*(\d+)", hsts_val, re.IGNORECASE)
        max_age = int(m_age.group(1)) if m_age else 0
        if not m_age or max_age < 15_552_000:
            findings.append({
                "id": "weak_hsts_max_age",
                "name": "Weak HSTS Header (max-age Too Short or Zero)",
                "severity": "medium" if max_age == 0 else "low",
                "category": "Transport Security",
                "technical": f"Strict-Transport-Security sets max-age={max_age}s (recommended: >= 31536000 / 1 year).",
                "business": "A short or zero HSTS max-age expires quickly (or disables HSTS), leaving returning users open to SSL-stripping attacks.",
                "evidence": f"Strict-Transport-Security: {hsts_val[:120]}",
            })

    # ── 7. Server header leaking version ─────────────────────────────────────
    server = headers_lower.get("server", "")
    if any(tech in server.lower() for tech in ["apache/", "nginx/", "php/", "express/"]):
        findings.append({
            "id": "server_version_leak",
            "name": "Server Version Exposed in Headers",
            "severity": "low",
            "category": "Information Disclosure",
            "technical": f"Server header exposes technology version: {server}",
            "business": "Attackers can use exact version numbers to look up known vulnerabilities for your specific server version.",
            "evidence": f"Server: {server}",
        })

    # ── 8. X-Powered-By leaking framework ────────────────────────────────────
    powered_by = headers_lower.get("x-powered-by", "")
    if powered_by:
        findings.append({
            "id": "x_powered_by_leak",
            "name": "Framework Version Leaked via X-Powered-By",
            "severity": "low",
            "category": "Information Disclosure",
            "technical": f"X-Powered-By header reveals backend technology: {powered_by}",
            "business": "Reveals your tech stack to attackers, helping them target known vulnerabilities.",
            "evidence": f"X-Powered-By: {powered_by}",
        })

    # ── 9. Permissions-Policy (Feature-Policy) ────────────────────────────────
    if "permissions-policy" not in headers_lower and "feature-policy" not in headers_lower:
        findings.append({
            "id": "missing_permissions_policy",
            "name": "Missing Permissions-Policy Header",
            "severity": "low",
            "category": "Missing Security Header",
            "technical": (
                "No Permissions-Policy header found. This header controls what browser features "
                "(camera, microphone, geolocation, etc.) are accessible to the page and iframes."
            ),
            "business": (
                "Without Permissions-Policy, any third-party script embedded in your page "
                "can request access to users' camera, microphone, and location. "
                "Malicious third-party scripts or XSS payloads can silently spy on users."
            ),
            "evidence": "Permissions-Policy header not present",
        })

    # ── 10. Cross-Origin-Opener-Policy (COOP) ────────────────────────────────
    if "cross-origin-opener-policy" not in headers_lower:
        findings.append({
            "id": "missing_coop",
            "name": "Missing Cross-Origin-Opener-Policy (COOP) Header",
            "severity": "low",
            "category": "Missing Security Header",
            "technical": (
                "No Cross-Origin-Opener-Policy header. Without COOP, cross-origin pages can "
                "maintain a reference to your window object via window.opener, "
                "enabling Spectre-style side-channel attacks."
            ),
            "business": (
                "Attackers on malicious sites linked from your app can access shared memory "
                "and perform Spectre-based attacks to extract sensitive data. "
                "Set 'Cross-Origin-Opener-Policy: same-origin' to isolate your page."
            ),
            "evidence": "Cross-Origin-Opener-Policy header not present",
        })

    # ── 11. frame-ancestors check in CSP ──────────────────────────────────────
    x_frame = headers_lower.get("x-frame-options", "")
    if csp and not has_frame_ancestors and not x_frame:
        findings.append({
            "id": "missing_frame_ancestors",
            "name": "CSP Present But Missing frame-ancestors Directive",
            "severity": "medium",
            "category": "Clickjacking",
            "technical": (
                "Content-Security-Policy header is present but missing the 'frame-ancestors' directive, "
                "and no X-Frame-Options header is set. The page can be embedded in iframes on any origin."
            ),
            "business": (
                "Clickjacking attacks can trick users into clicking hidden buttons on your app "
                "embedded in an attacker's iframe. Add 'frame-ancestors: none' to your CSP "
                "or set X-Frame-Options: DENY."
            ),
            "evidence": f"CSP missing frame-ancestors: {csp[:100]}",
        })

    _attach_fixes(findings)
    logger.info(f"Header audit complete — {len(findings)} findings")
    return findings


_SCRIPT_TAG = re.compile(r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*>", re.IGNORECASE)
_INTEGRITY_ATTR = re.compile(r"\bintegrity\s*=", re.IGNORECASE)


def check_script_integrity(html_content: str, page_url: str) -> List[Dict[str, Any]]:
    """
    A script loaded from another site, without a Subresource Integrity check,
    runs with full trust: if that CDN is ever compromised or swaps the file,
    the page runs whatever it is given, unnoticed.
    """
    if not html_content:
        return []
    page_host = urlparse(page_url).netloc.lower()
    unprotected = []
    for match in _SCRIPT_TAG.finditer(html_content):
        tag, src = match.group(0), match.group(1)
        absolute = urljoin(page_url, src)
        host = urlparse(absolute).netloc.lower()
        if host and host != page_host and not _INTEGRITY_ATTR.search(tag):
            unprotected.append(absolute)
    if not unprotected:
        return []
    shown = unprotected[:5]
    return _attach_fixes([{
        "id": "missing_sri_script",
        "name": "Third-Party Script Without Subresource Integrity",
        "severity": "medium",
        "category": "Missing Security Header",
        "technical": (
            f"{len(unprotected)} script tag(s) load code from another domain with no 'integrity' "
            "attribute, so the browser cannot tell if the file it receives is the one the page expects."
        ),
        "business": (
            "If that CDN or third-party script is ever compromised, every visitor silently runs "
            "whatever code it is given. Add a Subresource Integrity (integrity=\"sha384-...\") "
            "attribute and crossorigin=\"anonymous\" to each cross-origin <script> tag."
        ),
        "evidence": "; ".join(shown) + (f" (+{len(unprotected) - len(shown)} more)" if len(unprotected) > 5 else ""),
    }])