"""
js_source_analyzer.py
─────────────────────
Deep static & source-code analysis for live websites.

Works in two layers on what a website serves:
  1. Client-side JS bundles, inline <script> blocks, and HTML source
     (__NEXT_DATA__ prop leaks, DOM XSS sinks, postMessage without origin check,
     localStorage token storage, weak crypto/randomness, open redirects,
     hardcoded dev/internal URLs, insecure HTTP forms, sensitive HTML comments,
     and lightweight AST/taint analysis via Opengrep on readable scripts).
  2. Source Map source-code recovery:
     - Passive: decodes inline `data:application/json;base64,...` sourceMappingURLs
       already embedded in downloaded JS bundles.
     - Active (verified sites only): fetches exposed `.js.map` files, extracts the
       original unminified `.ts`/`.tsx`/`.js`/`.jsx` files from `sourcesContent`
       (ignoring `node_modules/`), and runs full source-code analysis (`secret_scanner`,
       `code_analyzer`, and `opengrep` AST/taint rules) on the recovered source tree.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from scanner.code_analyzer import analyze_api_route
from scanner.opengrep import analyze_files as opengrep_analyze_files
from scanner.secret_scanner import scan_for_secrets
from utils.logger import get_logger
from utils.net_guard import GuardedAsyncClient

logger = get_logger(__name__)

# Caps to keep scans fast and memory-bounded on large bundles / source maps
MAX_SOURCEMAPS = 5
MAX_MAP_BYTES = 5_000_000
MAX_RECOVERED_FILES = 40
MAX_RECOVERED_FILE_BYTES = 150_000
SOURCE_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")


def _f(
    id: str,
    title: str,
    severity: str,
    category: str,
    technical: str,
    business: str,
    evidence: str,
    fix: Optional[str] = None,
    location: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "id": id,
        "title": title,
        "severity": severity,
        "category": category,
        "technical_detail": technical,
        "business_impact": business,
        "location": location,
        "evidence": evidence[:200] if evidence else "",
        "fix_available": bool(fix),
        "fix_code": fix,
    }


def _search(pattern: str, code: str, flags: int = 0) -> Optional[re.Match]:
    try:
        return re.search(pattern, code, flags)
    except re.error:
        return None


def _is_minified_bundle(code: str, source_url: str) -> bool:
    """Detect minified / compiled vendor+app JS bundles so library internals don't cause noise."""
    lower_url = source_url.lower()
    if any(v in lower_url for v in ("react-dom", "vendors-", "polyfill", "chunk-vendors")):
        return True
    lines = code.splitlines()
    if not lines:
        return False
    avg_line = len(code) / len(lines)
    if avg_line > 300 or any(len(line) > 4000 for line in lines[:30]):
        return True
    if len(code) > 60_000 and ("_reactListening" in code or "__SECRET_INTERNALS_DO_NOT_USE" in code):
        return True
    return False


def _in_doc_sample(code: str, pos: int) -> bool:
    """Skip matches inside embedded educational code-sample strings (e.g. CWE remediation examples)."""
    ctx = code[max(0, pos - 300):min(len(code), pos + 150)]
    return any(m in ctx for m in ("// WRONG:", "// SAFE:", "suggestedFix", "element.innerHTML = req.body", "CWE-"))


# ── Client JS / Bundle Vulnerability Checks ──────────────────────────────────

def _check_eval(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    # Skip webpack/babel global-this trick: eval("...") is excluded by (?!["'`])
    # Also avoid matching minified property names like .eval( or webpack __webpack_require__ wrappers
    m = _search(r'(?<![.\w$])\b(?:eval|new\s+Function)\s*\(\s*(?!["\'`\)])([A-Za-z_$][\w$.\[\]]*)', code)
    if not m:
        return None
    arg = m.group(1)
    if arg in ("this", "globalThis"):
        return None
    return _f(
        "js_eval_dynamic",
        "eval() / new Function() Called With Dynamic Input — Code Injection Risk",
        "critical",
        "Code Injection",
        f"'{m.group(0)[:80]}' executes dynamically constructed JavaScript. If user-controlled data reaches it, arbitrary JS runs in the browser.",
        "Attackers can steal session tokens, perform actions as the logged-in user, or exfiltrate sensitive DOM data. Replace with JSON.parse() or a safe lookup map.",
        m.group(0)[:80],
        "// Never pass dynamic variables to eval() or new Function():\nconst data = JSON.parse(userInput);",
        source_url,
    )


def _check_dom_xss_sinks(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    # Always flag explicit URL/query/hash -> DOM sink flows (even in minified bundles)
    tainted_sink = _search(
        r'(?:location\.(?:search|hash|href)|URLSearchParams|searchParams\.get)\b[\s\S]{0,160}?'
        r'(?:\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\()',
        code,
    )
    if tainted_sink and not _in_doc_sample(code, tainted_sink.start()):
        return _f(
            "js_dom_xss_url_sink",
            "DOM XSS Flow: URL/Query Input Reaches Unsafe HTML Sink",
            "critical",
            "Cross-Site Scripting (XSS)",
            "URL parameters or location hash values flow near an unsafe HTML sink (innerHTML / document.write / insertAdjacentHTML).",
            "An attacker can craft a malicious link that executes arbitrary JavaScript in victims' browsers and hijacks their sessions.",
            tainted_sink.group(0)[:120],
            "import DOMPurify from 'dompurify';\nelement.textContent = value; // or DOMPurify.sanitize(value)",
            source_url,
        )

    # Generic `.innerHTML = x` inside minified bundles hits React DOM internals (e.g. e.innerHTML=t)
    if _is_minified_bundle(code, source_url):
        return None

    m = _search(r'\.(?:innerHTML|outerHTML)\s*=\s*(?!["\'`])([A-Za-z_$][\w$.\[\]()?]*)|insertAdjacentHTML\s*\([^,]+,\s*(?!["\'`])([A-Za-z_$][\w$.\[\]()?]*)|document\.write(?:ln)?\s*\(\s*(?!["\'`])([A-Za-z_$][\w$.\[\]()?]*)', code)
    if m and not _in_doc_sample(code, m.start()):
        rhs = (m.group(1) or m.group(2) or m.group(3) or "").lower()
        if any(s in rhs for s in ("dompurify.sanitize", "purify.sanitize", "sanitizehtml", "escapehtml")):
            return None
        return _f(
            "js_dom_xss_innerhtml",
            "DOM XSS Sink: Dynamic HTML Insertion Detected",
            "high",
            "Cross-Site Scripting (XSS)",
            f"Direct DOM HTML write '{m.group(0)[:60]}' bypasses escaping. If user-controlled data reaches this sink, XSS occurs.",
            "Attackers can inject malicious scripts to steal tokens, redirect users, or take over accounts. Use textContent or sanitize with DOMPurify.",
            m.group(0)[:80],
            "import DOMPurify from 'dompurify';\nelement.innerHTML = DOMPurify.sanitize(userContent);",
            source_url,
        )
    return None


def _check_dangerously_set_inner_html(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    # In minified bundles, react-dom / next-themes / shadcn <style> emit single-letter dangerouslySetInnerHTML:{__html:p}
    is_minified = _is_minified_bundle(code, source_url)
    for m in re.finditer(
        r'dangerouslySetInnerHTML\s*[:=]\s*\{?\s*\{\s*__html\s*:\s*(?!["\'`])([A-Za-z_$][\w$.\[\]()?]*)',
        code,
    ):
        if _in_doc_sample(code, m.start()):
            continue
        expr = m.group(1).lower()
        if any(s in expr for s in ("dompurify.sanitize", "purify.sanitize", "sanitizehtml", "escapehtml")):
            continue
        ctx = code[max(0, m.start() - 80):m.end() + 40]
        # Skip next-themes ThemeProvider inline theme script & CSS <style> injection
        if "createElement(`script`" in ctx or "createElement('script'" in ctx or 'createElement("script"' in ctx:
            if "nonce:" in ctx:
                continue
        if "createElement(`style`" in ctx or "createElement('style'" in ctx or 'createElement("style"' in ctx:
            continue
        if is_minified and len(m.group(1)) <= 2:
            continue
        return _f(
            "js_dangerous_set_inner_html",
            "dangerouslySetInnerHTML Used With Dynamic Content — XSS Risk",
            "high",
            "Cross-Site Scripting (XSS)",
            f"React's built-in XSS escaping is bypassed via dangerouslySetInnerHTML ({{ __html: {m.group(1)[:40]} }}).",
            "If any user input or untrusted API data flows into __html without DOMPurify sanitization, attackers can run arbitrary JavaScript.",
            m.group(0)[:80],
            "import DOMPurify from 'dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
            source_url,
        )
    return None


def _check_postmessage_no_origin(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    for m in re.finditer(r"addEventListener\s*\(\s*['\"]message['\"]\s*,", code):
        if _in_doc_sample(code, m.start()):
            continue
        window_text = code[m.start():m.start() + 800]
        # Skip dedicated Web Worker heartbeat scripts (e.g. @supabase/realtime-js keepAlive timer)
        if 'postMessage({ event: "keepAlive" })' in window_text or "postMessage({event:`keepAlive`})" in window_text:
            continue
        if "HEARTBEAT_INTERVAL" in code[max(0, m.start() - 250):m.start()]:
            continue
        # React scheduler uses addEventListener("message", performWorkUntilDeadline) without reading event.data
        uses_data = bool(_search(r'\b(?:event|ev|evt|msg|e)\.data\b', window_text))
        if not uses_data:
            continue
        has_origin_check = bool(_search(r'\.origin\b|allowedOrigins|trustedOrigins', window_text))
        if has_origin_check:
            continue
        return _f(
            "js_postmessage_no_origin",
            "postMessage Listener Processes Data Without Origin Validation",
            "medium",
            "Cross-Origin Vulnerability",
            "A 'message' event listener reads event.data without checking event.origin.",
            "Any external website or popup can send crafted postMessage payloads to trigger unintended actions or inject data into your app.",
            window_text[:100],
            "window.addEventListener('message', (event) => {\n"
            "  if (event.origin !== 'https://your-trusted-origin.com') return;\n"
            "  handleMessage(event.data);\n});",
            source_url,
        )
    return None


def _check_localstorage_tokens(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    for m in re.finditer(
        r'(?:localStorage|sessionStorage)\.setItem\s*\(\s*["\']'
        r'(?:token|jwt|auth_token|access_token|refresh_token|id_token|session_token|bearer)["\']',
        code,
        re.IGNORECASE,
    ):
        if _in_doc_sample(code, m.start()):
            continue
        return _f(
            "js_localstorage_auth_token",
            "Auth Token Stored in Browser Storage — Accessible to XSS (CWE-312)",
            "medium",
            "Insecure Storage",
            f"Authentication token is persisted in web storage ({m.group(0)[:60]}). Any JavaScript running on the origin can read localStorage/sessionStorage.",
            "Any XSS flaw or compromised third-party script can silently steal user session tokens. Prefer HttpOnly, Secure, SameSite cookies.",
            m.group(0)[:80],
            "// Set session token via server Set-Cookie instead of localStorage:\n"
            "res.cookie('session', jwt, { httpOnly: true, secure: true, sameSite: 'lax' });",
            source_url,
        )
    return None


def _check_math_random_security(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    for m in re.finditer(r'Math\.random\s*\(\)', code):
        ctx = code[max(0, m.start() - 150):m.end() + 150].lower()
        if any(kw in ctx for kw in ("password", "secret", "otp", "reset_token", "resettoken", "sessionid", "csrf", "auth_token", "api_key")):
            return _f(
                "js_math_random_security",
                "Math.random() Used in Security-Sensitive Context",
                "high",
                "Insecure Randomness",
                "Math.random() is not cryptographically secure and can be predicted by attackers when used to generate tokens, OTPs, or secrets.",
                "Predictable reset tokens, CSRF nonces, or session IDs allow attackers to forge valid tokens and hijack accounts.",
                code[max(0, m.start() - 30):m.end() + 40],
                "const token = crypto.randomUUID(); // or crypto.getRandomValues(new Uint8Array(32))",
                source_url,
            )
    return None


def _check_open_redirect(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    patterns = [
        r'window\.location(?:\.href)?\s*=\s*(?:urlParams|searchParams|params)\.(?:get\(["\'](?:next|url|redirect|return|to)["\']|to|next|redirect)',
        r'(?:window\.)?location\.replace\s*\(\s*(?:searchParams|urlParams)\.get\(["\'](?:next|url|redirect)["\']',
    ]
    for p in patterns:
        m = _search(p, code, re.IGNORECASE)
        if m:
            return _f(
                "js_client_open_redirect",
                "Client-Side Open Redirect via URL Query Parameter (CWE-601)",
                "medium",
                "Open Redirect",
                "Client code assigns window.location directly from a URL search parameter without checking that it is a safe relative path.",
                "Attackers can send victims a link on your domain that immediately forwards them to a phishing login page.",
                m.group(0)[:80],
                "const next = searchParams.get('next') || '/';\n"
                "if (next.startsWith('/') && !next.startsWith('//')) router.push(next);",
                source_url,
            )
    return None


def _check_jwt_decode_no_verify(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    has_decode = bool(_search(r'\bjwt\.decode\s*\(', code))
    has_verify = bool(_search(r'\bjwt\.verify\s*\(', code))
    if has_decode and not has_verify:
        return _f(
            "js_jwt_decode_no_verify",
            "jwt.decode() Used Without jwt.verify() — Unverified Token Claims",
            "high",
            "Broken Authentication",
            "jwt.decode() parses JWT payloads without validating cryptographic signatures. Any client or attacker can craft arbitrary claims.",
            "If authorization decisions rely on unverified decoded JWT claims, attackers can forge admin or user identities.",
            "jwt.decode() found without jwt.verify()",
            "// Always verify JWT signatures server-side:\nconst payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });",
            source_url,
        )
    return None


def _check_hardcoded_credentials(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    weak = (
        "admin", "password", "password123", "123456", "qwerty",
        "letmein", "changeme", "admin123", "root123",
    )
    pat = "|".join(
        rf'(?:admin_?password|default_?password|master_?password|db_?password|password|passwd)\s*[:=]\s*["\'](?:{w})["\']'
        for w in weak
    )
    m = _search(pat, code, re.IGNORECASE)
    if not m:
        return None
    return _f(
        "js_hardcoded_credentials",
        "Hardcoded Default / Weak Password Found in Client Code",
        "critical",
        "Hardcoded Credentials",
        f"A hardcoded default or weak password literal was found in client code: '{m.group(0)[:60]}'.",
        "Anyone inspecting the website's JavaScript can read this credential and log in immediately.",
        m.group(0)[:80],
        "// Remove credentials from client bundles and enforce server-side authentication.",
        source_url,
    )


def _check_internal_dev_urls(code: str, source_url: str, page_url: str) -> Optional[Dict[str, Any]]:
    # Only flag localhost / private IP backend URLs when scanning a public non-local site
    page_host = (urlparse(page_url).hostname or "").lower()
    if page_host in ("localhost", "127.0.0.1", "0.0.0.0", ""):
        return None
    for m in re.finditer(
        r'["\'`](https?://(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/[^"\'`\s]{0,60})?)["\'`]',
        code,
    ):
        found_url = m.group(1)
        before = code[max(0, m.start() - 12):m.start()]
        ctx = code[max(0, m.start() - 50):m.end() + 50].lower()
        if "||" in before or "??" in before:
            continue
        # @supabase/gotrue-js embeds `http://localhost:9999` next to `supabase.auth.token` as an unused default constant
        if "localhost:9999" in found_url and "supabase.auth.token" in ctx:
            continue
        if "localhost:3000" in found_url and "example" in ctx:
            continue
        return _f(
            "js_hardcoded_internal_url",
            "Internal / Localhost Backend URL Exposed in Production Bundle",
            "low",
            "Information Disclosure",
            f"Production JavaScript references an internal/local URL: '{found_url}'.",
            "Exposes internal hostnames/ports or indicates a broken development API configuration shipped to production.",
            found_url,
            "// Use environment-configured public URLs in production builds.",
            source_url,
        )
    return None


def _check_sensitive_console_logging(code: str, source_url: str) -> Optional[Dict[str, Any]]:
    # Only match explicit secret identifiers passed as values (e.g. console.log("secret:", apiKey, password))
    # Never match generic "key" string warnings like React's "unique key prop"
    m = _search(
        r'console\.(?:log|debug|info|warn|error)\s*\([^)\n]{0,120}\b(?:password|passwd|access_token|refresh_token|api_secret|private_key|secret_key|client_secret)\b[^)\n]{0,40}\)',
        code,
        re.IGNORECASE,
    )
    if not m:
        return None
    return _f(
        "js_sensitive_data_logged",
        "Sensitive Credential / Token Variables Logged to Browser Console",
        "medium",
        "Information Disclosure",
        "Client-side console logging references sensitive fields (password, token, secret). Values logged to console can be read in DevTools or browser telemetry.",
        "Users or shared support sessions / error trackers may capture leaked credentials or session tokens.",
        m.group(0)[:100],
        "// Remove console.log() statements referencing credentials before building for production.",
        source_url,
    )


# ── HTML Source & __NEXT_DATA__ Inspection ───────────────────────────────────

_SENSITIVE_PROP_KEYS = {
    "password", "passwordhash", "password_hash", "hashedpassword", "hashed_password",
    "salt", "secret", "apikey", "api_key", "privatekey", "private_key",
    "servicerole", "service_role", "service_role_key", "accesstoken", "access_token",
    "refreshtoken", "refresh_token", "databaseurl", "database_url", "jwtsecret", "jwt_secret",
    "clientsecret", "client_secret", "stripesecret", "stripe_secret",
}


def _walk_sensitive_keys(obj: Any, path: str = "") -> List[str]:
    hits: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            full = f"{path}.{k}" if path else str(k)
            if kl in _SENSITIVE_PROP_KEYS and isinstance(v, (str, int, float)) and str(v).strip():
                hits.append(full)
            elif isinstance(v, (dict, list)) and len(hits) < 10:
                hits.extend(_walk_sensitive_keys(v, full))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:20]):
            if len(hits) >= 10:
                break
            hits.extend(_walk_sensitive_keys(item, f"{path}[{idx}]"))
    return hits[:10]


def analyze_html_source(html_content: str, page_url: str) -> List[Dict[str, Any]]:
    """Inspect HTML source for Next.js SSR data leaks, insecure forms, and secret comments."""
    if not html_content:
        return []
    findings: List[Dict[str, Any]] = []

    # 1. Next.js __NEXT_DATA__ serialized server props leak
    next_data_match = re.search(
        r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>([\s\S]*?)</script>',
        html_content,
        re.IGNORECASE,
    )
    if next_data_match:
        try:
            data = json.loads(next_data_match.group(1))
            props = data.get("props", {})
            leaked_keys = _walk_sensitive_keys(props)
            if leaked_keys:
                findings.append(_f(
                    "next_data_sensitive_leak",
                    "Next.js __NEXT_DATA__ Serializes Sensitive Fields to Browser",
                    "critical",
                    "Information Disclosure",
                    f"Server-rendered __NEXT_DATA__ JSON contains sensitive property names: {', '.join(leaked_keys[:5])}. Every visitor can read __NEXT_DATA__ in view-source.",
                    "When getServerSideProps returns full database rows (e.g. passwordHash, secret tokens, API keys), those secrets are sent directly to every user's browser.",
                    f"Keys in __NEXT_DATA__: {', '.join(leaked_keys[:5])}",
                    "// Explicitly pick only safe public fields in getServerSideProps:\n"
                    "return { props: { user: { id: user.id, name: user.name } } };",
                    page_url,
                ))
        except (ValueError, TypeError):
            pass

    # 2. Forms submitting over plaintext HTTP (especially with password inputs)
    insecure_form = re.search(
        r'<form\b[^>]*\baction=["\'](http://[^"\']+)["\'][^>]*>',
        html_content,
        re.IGNORECASE,
    )
    if insecure_form:
        findings.append(_f(
            "insecure_http_form_action",
            "HTML Form Submits Data Over Plaintext HTTP",
            "high",
            "Transport Security",
            f"A <form> element sets action='{insecure_form.group(1)[:80]}' over unencrypted HTTP.",
            "Form submissions (passwords, personal details, tokens) can be intercepted or modified in transit by anyone on the network.",
            insecure_form.group(0)[:120],
            "<!-- Change form action to HTTPS: -->\n<form action=\"https://...\" method=\"POST\">",
            page_url,
        ))

    # 3. Password input served on plain HTTP page
    if page_url.startswith("http://") and re.search(r'<input\b[^>]*type=["\']password["\']', html_content, re.IGNORECASE):
        findings.append(_f(
            "password_field_over_http",
            "Password Input Field Served on Plaintext HTTP Page",
            "critical",
            "Transport Security",
            "A password input field is rendered on an unencrypted http:// page.",
            "Credentials entered on this page are transmitted in cleartext and browsers mark the login form as 'Not Secure'.",
            "<input type=\"password\"> on http:// page",
            "// Serve all authentication pages exclusively over HTTPS with HSTS enabled.",
            page_url,
        ))

    # 4. Sensitive HTML comments (credentials / secret TODOs)
    comment_matches = re.findall(r'<!--([\s\S]{4,400}?)-->', html_content)
    for c in comment_matches:
        if re.search(r'\b(?:password|passwd|api[_-]?key|secret[_-]?key|access_token|backdoor|bypass auth)\s*[:=]', c, re.IGNORECASE):
            findings.append(_f(
                "html_sensitive_comment",
                "Sensitive Information Found Inside HTML Comment",
                "medium",
                "Information Disclosure",
                "An HTML comment in the rendered page mentions a password, secret, or API key.",
                "HTML comments are publicly visible via 'View Page Source' and often leak developer credentials or internal notes.",
                f"<!-- {c.strip()[:80]} -->",
                "<!-- Remove sensitive comments from templates before deploying to production -->",
                page_url,
            ))
            break

    # 5. External target="_blank" links missing rel="noopener" (Reverse Tabnabbing)
    page_host = (urlparse(page_url).hostname or "").lower()
    unsafe_blank_urls: List[str] = []
    for tag_m in re.finditer(r'<a\b[^>]*>', html_content, re.IGNORECASE):
        tag = tag_m.group(0)
        if not re.search(r'\btarget\s*=\s*["\']?_blank["\']?', tag, re.IGNORECASE):
            continue
        href_m = re.search(r'\bhref\s*=\s*["\'](https?://[^"\']+)["\']', tag, re.IGNORECASE)
        if not href_m:
            continue
        link_host = (urlparse(href_m.group(1)).hostname or "").lower()
        if not link_host or (page_host and link_host == page_host):
            continue
        rel_m = re.search(r'\brel\s*=\s*["\']([^"\']*)["\']', tag, re.IGNORECASE)
        rel_val = rel_m.group(1).lower() if rel_m else ""
        if "noopener" not in rel_val and "noreferrer" not in rel_val:
            unsafe_blank_urls.append(href_m.group(1))
    if unsafe_blank_urls:
        findings.append(_f(
            "tabnabbing_missing_noopener",
            "External target='_blank' Links Missing rel='noopener noreferrer'",
            "low",
            "Reverse Tabnabbing",
            f"{len(unsafe_blank_urls)} external link(s) use target='_blank' without rel='noopener' or 'noreferrer'.",
            "On older browsers or relaxed COOP configurations, opened third-party pages can navigate window.opener to a phishing page.",
            "; ".join(unsafe_blank_urls[:3]),
            '<a href="https://example.com" target="_blank" rel="noopener noreferrer">Link</a>',
            page_url,
        ))

    return findings


# ── Source Map Recovery & Original Source Code Analysis ──────────────────────

def _extract_source_files_from_map(map_text: str, map_label: str) -> Dict[str, str]:
    """
    Parse a JS SourceMap v3 JSON and return {filepath: source_code} for app code
    (excluding node_modules / webpack runtime).
    """
    if len(map_text) > MAX_MAP_BYTES:
        return {}
    try:
        data = json.loads(map_text)
    except (ValueError, TypeError):
        return {}
    sources = data.get("sources")
    contents = data.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        return {}

    recovered: Dict[str, str] = {}
    for src_path, src_code in zip(sources, contents):
        if len(recovered) >= MAX_RECOVERED_FILES:
            break
        if not isinstance(src_path, str) or not isinstance(src_code, str):
            continue
        clean_path = src_path.replace("webpack://", "").lstrip("./")
        lower = clean_path.lower()
        if any(skip in lower for skip in ("node_modules/", "/webpack/", "webpack/runtime", "vite/preload-helper")):
            continue
        if not lower.endswith(SOURCE_EXTS):
            clean_path = f"{clean_path}.js"
        if len(src_code) < 30 or len(src_code) > MAX_RECOVERED_FILE_BYTES:
            continue
        recovered[f"{map_label}::{clean_path}"] = src_code
    return recovered


def extract_inline_sourcemaps(bundle_files: Dict[str, str]) -> Dict[str, str]:
    """Decode any inline base64 sourceMappingURLs already shipped inside JS bundles (passive)."""
    recovered: Dict[str, str] = {}
    pat = re.compile(r'sourceMappingURL=data:application/json(?:;charset=[^;]+)?;base64,([A-Za-z0-9+/=]+)')
    for bundle_url, content in bundle_files.items():
        m = pat.search(content[-4096:])  # sourceMappingURL is at the tail of bundles
        if not m:
            continue
        try:
            raw = base64.b64decode(m.group(1), validate=True).decode("utf-8", errors="replace")
            recovered.update(_extract_source_files_from_map(raw, bundle_url))
        except Exception:
            continue
        if len(recovered) >= MAX_RECOVERED_FILES:
            break
    return recovered


async def fetch_exposed_sourcemaps(
    base_url: str,
    bundle_files: Dict[str, str],
    bundle_urls: List[str],
) -> Tuple[Dict[str, str], List[str]]:
    """
    Active mode only: fetch exposed `.js.map` files (from bundle_urls or //# sourceMappingURL)
    on the same origin using GuardedAsyncClient and recover original app source files.
    """
    base_host = (urlparse(base_url).hostname or "").lower()
    candidates: List[str] = []

    # 1. Explicit sourceMappingURL comments inside downloaded bundles
    sm_pat = re.compile(r'//[#@]\s*sourceMappingURL=([^\s\n"\']+)')
    for b_url, content in bundle_files.items():
        m = sm_pat.search(content[-4096:])
        if m:
            ref = m.group(1).strip()
            if not ref.startswith("data:"):
                resolved = urljoin(b_url, ref)
                if (urlparse(resolved).hostname or "").lower() == base_host:
                    candidates.append(resolved)

    # 2. Conventional <bundle>.map for same-host JS URLs
    for b_url in bundle_urls:
        parsed = urlparse(b_url)
        if parsed.hostname and parsed.hostname.lower() == base_host and parsed.path.endswith(".js"):
            candidates.append(f"{parsed.scheme}://{parsed.netloc}{parsed.path}.map")

    seen: set = set()
    unique = [u for u in candidates if not (u in seen or seen.add(u))][:MAX_SOURCEMAPS]
    if not unique:
        return {}, []

    recovered: Dict[str, str] = {}
    found_map_urls: List[str] = []

    async with GuardedAsyncClient(timeout=8.0, verify=False, follow_redirects=True) as client:
        for map_url in unique:
            try:
                res = await client.get(map_url)
                if res.status_code != 200 or len(res.content) > MAX_MAP_BYTES:
                    continue
                files = _extract_source_files_from_map(res.text, map_url)
                if files:
                    found_map_urls.append(map_url)
                    recovered.update(files)
            except Exception:
                continue
            if len(recovered) >= MAX_RECOVERED_FILES:
                break

    return recovered, found_map_urls


def analyze_recovered_sources(sources: Dict[str, str]) -> List[Dict[str, Any]]:
    """
    Run full source-code rules (`code_analyzer`, `secret_scanner`, `opengrep`)
    against original unminified source files recovered from source maps.
    """
    if not sources:
        return []

    findings: List[Dict[str, Any]] = []
    seen_keys: set = set()

    for virtual_path, code in sources.items():
        # Run code_analyzer rules (skip placeholder api_looks_ok)
        for f in analyze_api_route(code):
            if f.get("id") == "api_looks_ok":
                continue
            key = f"src_{f['id']}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(_f(
                    f"src_{f['id']}",
                    f"Source Code Flaw in {virtual_path.split('::', 1)[-1]}: {f['name']}",
                    f["severity"],
                    f["category"],
                    f["technical"],
                    f["business"],
                    f.get("evidence", ""),
                    f.get("fix"),
                    virtual_path,
                ))

        # Run secret scanner on recovered original source
        for f in scan_for_secrets(code, virtual_path):
            key = f"src_secret_{f['pattern_id']}_{f.get('evidence', '')[:8]}"
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(_f(
                    f["pattern_id"],
                    f"{f['name']} (Recovered Source)",
                    f["severity"],
                    f["category"],
                    f["technical"],
                    f["business"],
                    f.get("evidence", ""),
                    None,
                    virtual_path,
                ))

    # Run Opengrep AST + taint analysis on recovered files (normalizing virtual paths)
    clean_map = {f"src_{i}{'.ts' if p.endswith(('.ts', '.tsx')) else '.js'}": (p, c)
                 for i, (p, c) in enumerate(sources.items())}
    og = opengrep_analyze_files({k: v[1] for k, v in clean_map.items()})
    if og.get("status") == "ok":
        for item in og.get("findings", []):
            rule = item["id"].split(":", 1)[0]
            orig_path = clean_map.get(item["file"], (item["file"],))[0]
            if f"og_{rule}" not in seen_keys:
                seen_keys.add(f"og_{rule}")
                findings.append(_f(
                    f"src_{rule}",
                    f"{item['name']} ({orig_path.split('::', 1)[-1]})",
                    item["severity"],
                    item["category"],
                    item["technical"],
                    item["business"],
                    item.get("evidence", ""),
                    None,
                    orig_path,
                ))

    return findings


# ── Main Entry Points ────────────────────────────────────────────────────────

def analyze_js_source(
    js_content: str,
    source_url: str = "bundle",
    page_url: str = "",
) -> List[Dict[str, Any]]:
    """Run client-side JS/bundle vulnerability checks on a single script or bundle."""
    if not js_content or len(js_content) < 40:
        return []

    findings: List[Dict[str, Any]] = []
    checks = [
        _check_eval,
        _check_dom_xss_sinks,
        _check_dangerously_set_inner_html,
        _check_postmessage_no_origin,
        _check_localstorage_tokens,
        _check_math_random_security,
        _check_open_redirect,
        _check_jwt_decode_no_verify,
        _check_hardcoded_credentials,
        _check_sensitive_console_logging,
    ]

    for check in checks:
        try:
            res = check(js_content, source_url)
            if res:
                findings.append(res)
        except Exception as e:
            logger.debug(f"JS check {check.__name__} failed: {e}")

    try:
        internal_url_finding = _check_internal_dev_urls(js_content, source_url, page_url or source_url)
        if internal_url_finding:
            findings.append(internal_url_finding)
    except Exception:
        pass

    return findings


async def run_website_source_analysis(
    base_url: str,
    bundle_data: Dict[str, Any],
    active: bool = False,
) -> Dict[str, Any]:
    """
    Analyze all source code obtainable from a website:
      - HTML source (__NEXT_DATA__, forms, sensitive comments)
      - Inline <script> blocks & downloaded JS bundles
      - Opengrep AST/taint analysis on non-minified scripts / inline scripts
      - Inline base64 source maps (passive) + exposed .js.map recovery (active only)
    """
    findings: List[Dict[str, Any]] = []
    seen_ids: set = set()

    def _add(items: List[Dict[str, Any]]):
        for item in items:
            fid = item["id"]
            if fid not in seen_ids:
                seen_ids.add(fid)
                findings.append(item)

    html_content = bundle_data.get("html_content", "") or ""
    bundle_files: Dict[str, str] = bundle_data.get("bundle_files") or {}
    bundle_urls: List[str] = bundle_data.get("bundle_urls") or []
    inline_scripts: List[str] = bundle_data.get("inline_scripts") or []
    js_content: str = bundle_data.get("js_content") or ""

    # 1. HTML source inspection
    _add(analyze_html_source(html_content, bundle_data.get("final_url") or base_url))

    # 2. Client JS bundles & inline scripts
    if bundle_files:
        for b_url, content in bundle_files.items():
            _add(analyze_js_source(content, b_url, base_url))
    elif js_content:
        _add(analyze_js_source(js_content, base_url, base_url))

    for idx, inline_js in enumerate(inline_scripts):
        _add(analyze_js_source(inline_js, f"{base_url}#inline-script-{idx + 1}", base_url))

    # 3. Opengrep AST + taint analysis on readable JS (inline scripts & unminified bundles < 120KB)
    readable_scripts: Dict[str, str] = {}
    for idx, inline_js in enumerate(inline_scripts):
        if len(inline_js) <= 120_000:
            readable_scripts[f"inline_script_{idx + 1}.js"] = inline_js
    for idx, (b_url, content) in enumerate(bundle_files.items()):
        if len(content) <= 120_000 and not _is_minified_bundle(content, b_url):
            readable_scripts[f"bundle_{idx + 1}.js"] = content

    if readable_scripts:
        og = await asyncio.to_thread(opengrep_analyze_files, readable_scripts)
        if og.get("status") == "ok":
            for item in og.get("findings", []):
                rule = item["id"].split(":", 1)[0]
                _add([_f(
                    f"web_og_{rule}",
                    f"{item['name']} ({item['file']})",
                    item["severity"],
                    item["category"],
                    item["technical"],
                    item["business"],
                    item.get("evidence", ""),
                    None,
                    base_url,
                )])

    # 4. Source map recovery: inline (passive) + exposed .js.map (active only)
    recovered_sources = extract_inline_sourcemaps(bundle_files)
    exposed_map_urls: List[str] = []
    if active and (bundle_files or bundle_urls):
        active_sources, exposed_map_urls = await fetch_exposed_sourcemaps(
            base_url, bundle_files, bundle_urls
        )
        recovered_sources.update(active_sources)

    if recovered_sources:
        logger.info(f"Recovered {len(recovered_sources)} original source file(s) from source maps")
        src_findings = await asyncio.to_thread(analyze_recovered_sources, recovered_sources)
        _add(src_findings)

    return {
        "findings": findings,
        "recovered_source_files": len(recovered_sources),
        "recovered_sources": recovered_sources,
        "exposed_sourcemaps_parsed": exposed_map_urls,
        "readable_scripts": readable_scripts,
    }


def analyze_all_bundles(bundle_contents: List[str], bundle_urls: List[str]) -> List[Dict[str, Any]]:
    """Backward-compatible helper to analyze a list of JS bundles."""
    all_findings: List[Dict[str, Any]] = []
    seen_ids: set = set()
    for content, url in zip(bundle_contents, bundle_urls):
        for finding in analyze_js_source(content, url):
            if finding["id"] not in seen_ids:
                seen_ids.add(finding["id"])
                all_findings.append(finding)
    return all_findings
