import re
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse

from utils.logger import get_logger

logger = get_logger(__name__)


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

    # ── 2. CORS wildcard ─────────────────────────────────────────────────────
    cors = headers_lower.get("access-control-allow-origin", "")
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
    return [{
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
    }]