import asyncio
import re
from difflib import SequenceMatcher
from typing import List, Dict, Any, Optional
from urllib.parse import urlparse, urljoin

import httpx

from utils.logger import get_logger
from utils.net_guard import GuardedAsyncClient

logger = get_logger(__name__)

_UNSET = object()


async def _get_spa_baseline(client: httpx.AsyncClient, base_url: str) -> Optional[str]:
    """Fetch a nonexistent route once to fingerprint SPA 200-OK index.html fallbacks."""
    try:
        res = await client.get(
            urljoin(base_url, "/__vibesecurity_spa_baseline_check__"),
            follow_redirects=False,
        )
        if res.status_code == 200:
            lower = res.text.lower()
            if "<html" in lower and len(lower) >= 20:
                return lower
    except Exception:
        pass
    return None


def _is_spa_fallback(content_lower: str, spa_baseline_lower: Optional[str]) -> bool:
    """Return True when HTML content matches the unknown-route SPA fallback shell."""
    if not spa_baseline_lower or "<html" not in content_lower:
        return False
    norm_a = re.sub(r"\s+", " ", content_lower).strip()
    norm_b = re.sub(r"\s+", " ", spa_baseline_lower).strip()
    if norm_a == norm_b:
        return True
    if abs(len(norm_a) - len(norm_b)) <= max(120, int(0.05 * max(len(norm_b), 1))):
        matcher = SequenceMatcher(None, norm_a[:4000], norm_b[:4000])
        return matcher.quick_ratio() >= 0.92 and matcher.ratio() >= 0.92
    return False

async def run_passive_probes(base_url: str, bundle_urls: List[str]) -> List[Dict[str, Any]]:
    """Checks that only load the home page and its own scripts."""
    findings = []
    async with GuardedAsyncClient(timeout=5.0, verify=False) as client:
        results = await asyncio.gather(
            probe_cookie_security(client, base_url),
            probe_mixed_content(client, base_url),
            probe_js_library_versions(client, bundle_urls),
            return_exceptions=True,
        )
    for r in results:
        if isinstance(r, dict) and r:
            findings.append(r)
        elif isinstance(r, list):
            findings.extend(r)
    return findings


async def run_active_probes(base_url: str, bundle_urls: List[str], endpoints: List[str]) -> List[Dict[str, Any]]:
    """Runs active network probes in parallel."""
    findings = []
    
    async with GuardedAsyncClient(timeout=5.0, verify=False) as client:
        # Fingerprint SPA fallback HTML once so /admin, /docs, /health probes ignore index.html copies
        spa_baseline = await _get_spa_baseline(client, base_url)

        # 1. Source map checking
        source_map_tasks = [probe_source_map(client, url) for url in bundle_urls]
        
        # 2. Common path fuzzing
        common_paths = [
            '/.env', '/.env.local', '/.env.production',
            '/.git/config', '/.next/build-manifest.json', '/package.json',
            '/docker-compose.yml', '/.aws/credentials',
            '/backup.sql', '/dump.sql', '/firebase.json', '/firestore.rules',
            '/supabase/config.toml', '/.DS_Store',
            '/actuator/env', '/actuator/health', '/metrics',
            '/phpinfo.php', '/server-status', '/wp-config.php.bak',
            '/.htpasswd', '/elmah.axd',
        ]
        path_tasks = [probe_common_path(client, base_url, path) for path in common_paths]
        
        # 3. CORS Reflection
        cors_tasks = [probe_cors(client, base_url, ep) for ep in endpoints]
        
        # 4. GraphQL Introspection
        graphql_tasks = [probe_graphql(client, base_url)]

        # 5. NEW: Robots.txt leak scan
        robots_task = [probe_robots_txt(client, base_url)]

        # 6. NEW: Admin panel exposure
        admin_task = [probe_admin_panels(client, base_url, spa_baseline=spa_baseline)]

        # 7. NEW: Swagger / OpenAPI docs exposed
        swagger_task = [probe_swagger_docs(client, base_url, spa_baseline=spa_baseline)]

        # 8. NEW: Debug endpoints
        debug_task = [probe_debug_endpoints(client, base_url, spa_baseline=spa_baseline)]

        # 9. NEW: .git directory exposed
        git_task = [probe_git_directory(client, base_url)]

        # 10. NEW: Directory listing
        dir_listing_task = [probe_directory_listing(client, base_url)]

        # 11. NEW: Cookie security flags
        cookie_task = [probe_cookie_security(client, base_url)]

        # 12. NEW: JS library version fingerprinting
        lib_task = [probe_js_library_versions(client, bundle_urls)]

        # 13. NEW: Error page stack trace exposure
        error_task = [probe_error_page_info(client, base_url)]

        # 14. NEW: Open redirect vulnerability
        redirect_task = [probe_open_redirect(client, base_url)]

        # 15. NEW: Mixed content (HTTP assets on HTTPS page)
        mixed_content_task = [probe_mixed_content(client, base_url)]

        # 16. NEW: Preview deployment domains
        preview_deploy_task = [probe_preview_deployments(base_url)]

        results = await asyncio.gather(
            *source_map_tasks,
            *path_tasks,
            *cors_tasks,
            *graphql_tasks,
            *robots_task,
            *admin_task,
            *swagger_task,
            *debug_task,
            *git_task,
            *dir_listing_task,
            *cookie_task,
            *lib_task,
            *error_task,
            *redirect_task,
            *mixed_content_task,
            *preview_deploy_task,
            return_exceptions=True
        )
        
        for r in results:
            if isinstance(r, dict):
                findings.append(r)
            elif isinstance(r, list):
                findings.extend(r)
                
    return findings


# ── FINAL BATCH NEW PROBES ────────────────────────────────────────────────────

def _version_tuple(version_str: str) -> tuple:
    try:
        return tuple(int(p) for p in version_str.split("."))
    except ValueError:
        return ()


async def probe_js_library_versions(client: httpx.AsyncClient, bundle_urls: List[str]) -> Dict[str, Any]:
    """Detect known vulnerable JS library versions in bundle content."""
    # Known vulnerable version patterns: library name -> (regex for version, min_safe_tuple or None, min safe label)
    VULNERABLE_LIBS = [
        ("jQuery",      r'jquery[/@\s:-]+v?([12]\.\d+\.\d+)',       None,        "3.x"),
        ("lodash",      r'lodash[/@\s:-]+v?([34]\.\d+\.\d+)',       (4, 17, 21), "4.17.21"),
        ("moment",      r'moment[/@\s:-]+v?(2\.\d+\.\d+)',          None,        "N/A (deprecated)"),
        ("angularjs",   r'angular[/@\s:-]+v?(1\.\d+\.\d+)',         None,        "2+"),
        ("bootstrap",   r'bootstrap[/@\s:-]+v?([23]\.\d+\.\d+)',    None,        "5.x"),
        ("handlebars",  r'handlebars[/@\s:-]+v?(4\.0\.[0-6])',      None,        "4.7.7"),
        ("marked",      r'marked[/@\s:-]+v?(0\.[3-7]\.\d+)',        None,        "4.x"),
        ("axios",       r'axios[/@\s:-]+v?(0\.[1-9]\.\d+)',         None,        "1.x"),
    ]
    found = []
    seen_libs = set()
    for bundle_url in bundle_urls[:3]:  # Limit to first 3 bundles
        try:
            res = await client.get(bundle_url, follow_redirects=True)
            if res.status_code != 200:
                continue
            content = res.text[:50000]  # First 50KB
            for lib_name, pattern, min_safe, _safe_label in VULNERABLE_LIBS:
                match = re.search(pattern, content, re.IGNORECASE)
                if match:
                    version = match.group(1)
                    if min_safe and _version_tuple(version) >= min_safe:
                        continue
                    label = f"{lib_name} v{version}"
                    if label not in seen_libs:
                        seen_libs.add(label)
                        found.append(label)
        except Exception:
            pass

    if found:
        return {
            "id": "outdated_js_libraries",
            "title": f"Outdated/Vulnerable JS Libraries Detected: {', '.join(found)}",
            "severity": "high",
            "category": "Vulnerable Dependencies",
            "technical_detail": (
                f"Detected older versions of JavaScript libraries in the bundle: {', '.join(found)}. "
                "These versions have known CVEs (security vulnerabilities) that are publicly documented "
                "and actively exploited. Attackers use version fingerprinting to target known exploits."
            ),
            "business_impact": (
                "Using libraries with known CVEs means attackers have a pre-written exploit for your app. "
                "Old jQuery versions are vulnerable to XSS, old lodash to prototype pollution, "
                "old moment.js to ReDoS attacks. Update to latest versions immediately."
            ),
            "location": bundle_urls[0] if bundle_urls else None,
            "evidence": f"Detected: {', '.join(found)}",
            "fix_available": False,
            "fix_code": None
        }
    return None


import re as _re  # Already imported at top, alias for use inside function scope

async def probe_error_page_info(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check if error pages leak stack traces or internal path information."""
    # Hit a path that is unlikely to exist to trigger a 404/500
    test_paths = [
        "/__vibesecurity_test_nonexistent_path_xyz__",
        "/api/__vibesecurity_test_xyz__",
        "/api/v1/__vibesecurity_test_xyz__",
    ]
    stack_trace_patterns = [
        r'at\s+\w+\s*\(.*\.js:\d+:\d+\)',   # JS stack trace
        r'Traceback \(most recent call last\)',  # Python
        r'at\s+[A-Za-z.]+\.java:\d+',           # Java
        r'System\.Web\.HttpException',           # ASP.NET
        r'Warning:.*on line \d+',               # PHP
        r'Fatal error:.*in .* on line',         # PHP fatal
        r'undefined.*TypeError|ReferenceError', # Node.js
        r'/home/\w+/|/var/www/|/usr/src/',      # Absolute paths in errors
        r'node_modules/',                        # Node internal paths
    ]
    for path in test_paths:
        url = urljoin(base_url, path)
        try:
            res = await client.get(url, follow_redirects=True)
            content = res.text
            if len(content) < 10:
                continue
            for pattern in stack_trace_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return {
                        "id": "error_page_stack_trace",
                        "title": "Error Pages Expose Stack Traces / Internal Paths",
                        "severity": "medium",
                        "category": "Information Disclosure",
                        "technical_detail": (
                            f"A request to a non-existent path ({url}) triggered an error page "
                            "that contains stack trace information, internal file paths, or "
                            "framework-specific error details."
                        ),
                        "business_impact": (
                            "Stack traces reveal your file system structure, library versions, "
                            "framework details, and internal logic to attackers — accelerating "
                            "targeted attacks. Set NODE_ENV=production or configure custom error "
                            "pages that show user-friendly messages only."
                        ),
                        "location": url,
                        "evidence": f"Stack trace/path pattern found in error response at {url}",
                        "fix_available": False,
                        "fix_code": None
                    }
        except Exception:
            pass
    return None


async def probe_open_redirect(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check for open redirect vulnerabilities via common redirect parameters."""
    evil_url = "https://evil-vibesecurity-test.com"
    redirect_params = [
        f"?redirect={evil_url}",
        f"?redirect_to={evil_url}",
        f"?next={evil_url}",
        f"?url={evil_url}",
        f"?return={evil_url}",
        f"?returnUrl={evil_url}",
        f"?return_url={evil_url}",
        f"?goto={evil_url}",
        f"?continue={evil_url}",
        f"?dest={evil_url}",
    ]
    for param in redirect_params:
        test_url = base_url.rstrip('/') + param
        try:
            res = await client.get(test_url, follow_redirects=False)
            location = res.headers.get("location", "")
            # The destination host must be the foreign one, not merely appear in a query string
            sent_away = urlparse(location).hostname == urlparse(evil_url).hostname
            if res.status_code in (301, 302, 303, 307, 308) and sent_away:
                return {
                    "id": "open_redirect",
                    "title": f"Open Redirect Vulnerability Detected",
                    "severity": "medium",
                    "category": "Open Redirect",
                    "technical_detail": (
                        f"The application redirected to an arbitrary external URL via '{param}'. "
                        f"Redirect parameter accepted and followed to: {location[:80]}"
                    ),
                    "business_impact": (
                        "Open redirects are used in phishing attacks. Attackers send users a link "
                        "to your trusted domain that silently bounces them to a fake login page. "
                        "Since the link starts with your real domain, users trust it. "
                        "Validate redirect destinations against an allowlist of trusted URLs."
                    ),
                    "location": test_url,
                    "evidence": f"HTTP {res.status_code} Location: {location[:80]}",
                    "fix_available": False,
                    "fix_code": None
                }
        except Exception:
            pass
    return None


async def probe_mixed_content(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check if an HTTPS page loads resources over HTTP (mixed content)."""
    if not base_url.startswith("https://"):
        return None  # Only relevant for HTTPS sites
    try:
        res = await client.get(base_url, follow_redirects=True)
        if res.status_code != 200:
            return None
        html = res.text
        # Look for http:// in src, href, action attributes
        http_asset_patterns = [
            r'src=["\']http://[^"\']+["\']',
            r'href=["\']http://[^"\']+\.(?:css|js)["\']',
            r'action=["\']http://[^"\']+["\']',
            r'url\(["\']?http://[^"\'\)]+["\']?\)',  # CSS url()
        ]
        found_assets = []
        for pattern in http_asset_patterns:
            matches = re.findall(pattern, html, re.IGNORECASE)
            found_assets.extend(matches[:3])  # Max 3 per pattern
        if found_assets:
            return {
                "id": "mixed_content",
                "title": "Mixed Content: HTTP Resources Loaded on HTTPS Page",
                "severity": "medium",
                "category": "Transport Security",
                "technical_detail": (
                    f"HTTPS page at {base_url} loads {len(found_assets)} resource(s) over HTTP. "
                    f"Examples: {', '.join(found_assets[:2])}"
                ),
                "business_impact": (
                    "HTTP resources on an HTTPS page break the security guarantee of HTTPS. "
                    "Attackers on the same network (coffee shops, airports) can intercept "
                    "and modify these HTTP resources, injecting malicious scripts or content "
                    "into your HTTPS page. Browsers block mixed content and show security warnings."
                ),
                "location": base_url,
                "evidence": f"{len(found_assets)} HTTP asset(s) found: {', '.join(found_assets[:1])[:80]}",
                "fix_available": False,
                "fix_code": None
            }
    except Exception:
        pass
    return None

async def probe_preview_deployments(base_url: str) -> Dict[str, Any]:
    """Check if the URL is a Vercel, Netlify, or similar preview domain."""
    preview_domains = [".vercel.app", ".netlify.app", ".herokuapp.com", ".onrender.com", ".pages.dev"]
    from urllib.parse import urlparse
    netloc = urlparse(base_url).netloc.lower()
    
    for domain in preview_domains:
        if netloc.endswith(domain):
            return {
                "id": "preview_deployment_exposure",
                "title": f"Preview Deployment Detected: {domain}",
                "severity": "medium",
                "category": "Infrastructure Security",
                "technical_detail": (
                    f"The application is hosted on a preview or default provider domain ({domain}). "
                    "Preview deployments often bypass authentication and can expose unreleased features "
                    "or development databases if Vercel Protection (or equivalent) is disabled."
                ),
                "business_impact": (
                    "Search engines may index your preview deployments, leaking upcoming features to competitors. "
                    "Attackers use search engine dorks to find unprotected preview URLs and exploit them. "
                    "Enable Vercel Protection (SSO/Password) for all preview deployments."
                ),
                "location": base_url,
                "evidence": f"Domain {netloc} matches preview domain pattern",
                "fix_available": False,
                "fix_code": None
            }
    return None

async def probe_source_map(client: httpx.AsyncClient, bundle_url: str) -> Dict[str, Any]:
    parsed = urlparse(bundle_url)
    if not parsed.path.endswith('.js'):
        return None
    map_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}.map"
    try:
        res = await client.head(map_url, follow_redirects=True)
        if res.status_code == 200 and 'application/json' in res.headers.get('content-type', '').lower():
            return {
                "id": "source_map_exposure",
                "title": "Source Map Exposed",
                "severity": "high",
                "category": "Information Disclosure",
                "technical_detail": f"Found source map at {map_url}",
                "business_impact": "Attackers can download the entire un-minified frontend source code, including comments, hardcoded logic, and potentially secrets.",
                "location": map_url,
                "evidence": f"HTTP 200 OK for {map_url}",
                "fix_available": False,
                "fix_code": None
            }
    except Exception:
        pass
    return None

async def probe_common_path(client: httpx.AsyncClient, base_url: str, path: str) -> Dict[str, Any]:
    url = urljoin(base_url, path)
    try:
        res = await client.get(url, follow_redirects=True)
        if res.status_code == 200:
            content = res.text.lower()
            if len(content) < 5:
                return None

            is_html = '<html' in content or '<!doctype html' in content
            severity = "critical"
            is_sensitive = False

            # Server diagnostic HTML pages have strict multi-token non-SPA signatures
            if 'phpinfo' in path:
                if 'php version' in content and 'php credits' in content and 'configuration' in content:
                    is_sensitive, severity = True, "high"
            elif 'server-status' in path:
                if 'apache server status for' in content and 'server uptime' in content:
                    is_sensitive, severity = True, "medium"
            elif 'elmah.axd' in path:
                if 'error log for' in content and 'elmah' in content:
                    is_sensitive, severity = True, "high"
            elif is_html:
                # Vite/React/Next SPAs often return index.html (HTTP 200) for unknown routes
                return None
            elif 'package.json' in path and ('"dependencies"' in content or '"version"' in content):
                is_sensitive = True
            elif '.env' in path and ('=' in content and ('key' in content or 'password' in content or 'secret' in content or 'token' in content or 'url' in content)):
                is_sensitive = True
            elif '.git' in path and ('[core]' in content or 'repositoryformatversion' in content):
                is_sensitive = True
            elif '.aws' in path and ('[default]' in content or 'aws_access_key_id' in content):
                is_sensitive = True
            elif 'docker-compose' in path and ('services:' in content and ('image:' in content or 'build:' in content or 'environment:' in content)):
                is_sensitive = True
            elif 'build-manifest.json' in path and ('"pages"' in content or '"sortedpages"' in content):
                is_sensitive = True
            elif path.endswith('.sql') and ('create table' in content or 'insert into' in content or 'pg_dump' in content):
                is_sensitive = True
            elif 'firestore.rules' in path and ('rules_version' in content or 'allow read' in content):
                is_sensitive = True
            elif 'firebase.json' in path and ('"hosting"' in content or '"firestore"' in content):
                is_sensitive = True
            elif 'supabase/config.toml' in path and ('project_id' in content or '[api]' in content):
                is_sensitive = True
            elif '.ds_store' in path.lower() and res.content.startswith(b'\x00\x00\x00\x01Bud1'):
                is_sensitive = True
            elif 'actuator/env' in path and ('"propertysources"' in content and ('"activeprofiles"' in content or '"systemproperties"' in content)):
                is_sensitive = True
            elif 'actuator/health' in path and ('"status"' in content and ('"components"' in content or '"diskspace"' in content or '"db"' in content)):
                is_sensitive, severity = True, "medium"
            elif path.endswith('/metrics') and ('# help ' in content and '# type ' in content):
                is_sensitive, severity = True, "medium"
            elif 'wp-config.php.bak' in path and ('db_name' in content and 'db_password' in content):
                is_sensitive = True
            elif '.htpasswd' in path and re.search(
                r'^[A-Za-z0-9_.-]+:(?:\$apr1\$|\$2[aby]\$|\$5\$|\$6\$|\{SHA\}).+',
                res.text,
                re.MULTILINE,
            ):
                is_sensitive = True

            if is_sensitive:
                return {
                    "id": "common_path_exposure",
                    "title": f"Sensitive File Exposed: {path}",
                    "severity": severity,
                    "category": "Information Disclosure",
                    "technical_detail": f"Found exposed sensitive file at {url}",
                    "business_impact": "Directly exposes application configuration, secrets, metrics, or internal deployment structures.",
                    "location": url,
                    "evidence": f"HTTP 200 and the content has the format of {path}. Contents are not stored.",
                    "fix_available": False,
                    "fix_code": None
                }
    except Exception:
        pass
    return None

async def probe_cors(client: httpx.AsyncClient, base_url: str, endpoint: str) -> Dict[str, Any]:
    if not endpoint.startswith('/'):
        endpoint = '/' + endpoint
    url = urljoin(base_url, endpoint)
    evil_origin = "https://evil-vibesecurity-test.com"
    for origin in (evil_origin, "null"):
        try:
            res = await client.options(url, headers={"Origin": origin, "Access-Control-Request-Method": "GET"})
            allow_origin = res.headers.get("Access-Control-Allow-Origin", "").strip()
            allow_creds = res.headers.get("Access-Control-Allow-Credentials", "").strip()

            if allow_creds.lower() == "true" and allow_origin in (origin, "*"):
                is_null = origin == "null" and allow_origin == "null"
                is_reflected = allow_origin == origin
                return {
                    "id": "cors_null_origin" if is_null else "cors_misconfig",
                    "title": "CORS Accepts 'null' Origin With Credentials" if is_null else "Insecure CORS Policy",
                    "severity": "critical" if is_reflected else "high",
                    "category": "Security Misconfiguration",
                    "technical_detail": (
                        "Endpoint trusts Origin: null alongside Access-Control-Allow-Credentials: true (bypassable via sandboxed iframes)."
                        if is_null else "Endpoint reflects arbitrary Origin with credentials allowed."
                    ),
                    "business_impact": "Attackers can perform Cross-Site Request Forgery (CSRF) and steal authenticated data from logged-in users.",
                    "location": url,
                    "evidence": f"Origin: {origin} -> Access-Control-Allow-Origin: {allow_origin}, Access-Control-Allow-Credentials: {allow_creds}",
                    # Reflected origin or null origin with credentials is directly exploitable in a browser
                    "proof": is_reflected,
                    "fix_available": False,
                    "fix_code": None
                }
        except Exception:
            continue
    return None

async def probe_graphql(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    paths = ['/graphql', '/api/graphql', '/v1/graphql']
    query = {"query": "{ __schema { types { name } } }"}
    for path in paths:
        url = urljoin(base_url, path)
        try:
            res = await client.post(url, json=query)
            # An error message that merely mentions __schema is not introspection
            try:
                schema = res.json()["data"]["__schema"]["types"]
            except (ValueError, KeyError, TypeError):
                schema = None
            if res.status_code == 200 and isinstance(schema, list):
                return {
                    "id": "graphql_introspection",
                    "title": "GraphQL Introspection Enabled",
                    "severity": "high",
                    "category": "Information Disclosure",
                    "technical_detail": f"GraphQL introspection query succeeded at {url}",
                    "business_impact": "Attackers can dump the entire API schema, discovering hidden queries, mutations, and internal data structures.",
                    "location": url,
                    "evidence": "Successfully executed __schema query.",
                    "fix_available": False,
                    "fix_code": None
                }
        except Exception:
            pass
    return None


# ── NEW PROBES ─────────────────────────────────────────────────────────────────

async def probe_robots_txt(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check if robots.txt leaks sensitive internal paths."""
    url = urljoin(base_url, "/robots.txt")
    sensitive_paths = ["/admin", "/internal", "/manage", "/dashboard", "/api-docs",
                       "/config", "/staging", "/dev", "/backup", "/private", "/secret"]
    try:
        res = await client.get(url, follow_redirects=True)
        if res.status_code == 200 and "disallow" in res.text.lower():
            content = res.text.lower()
            found_paths = [p for p in sensitive_paths if p in content]
            if found_paths:
                return {
                    "id": "robots_txt_leaks_paths",
                    "title": "robots.txt Leaks Internal Admin Paths",
                    "severity": "medium",
                    "category": "Information Disclosure",
                    "technical_detail": (
                        f"robots.txt found at {url} with Disallow entries pointing to sensitive paths: "
                        f"{', '.join(found_paths)}. Robots.txt is publicly readable — "
                        "listing secret paths here is the opposite of hiding them."
                    ),
                    "business_impact": (
                        "Attackers and bots read robots.txt as a roadmap to your most sensitive pages. "
                        "Disallowing a path in robots.txt tells every bot exactly where your admin panel is. "
                        "Remove sensitive paths from robots.txt and protect them with authentication instead."
                    ),
                    "location": url,
                    "evidence": f"Disallowed paths found: {', '.join(found_paths)}",
                    "fix_available": False,
                    "fix_code": None
                }
    except Exception:
        pass
    return None


async def probe_admin_panels(
    client: httpx.AsyncClient,
    base_url: str,
    spa_baseline: Any = _UNSET,
) -> List[Dict[str, Any]]:
    """Check if admin panels are accessible without authentication."""
    if spa_baseline is _UNSET:
        spa_baseline = await _get_spa_baseline(client, base_url)
    admin_paths = [
        "/admin", "/admin/", "/admin/login",
        "/wp-admin", "/wp-admin/",
        "/manage", "/management",
        "/dashboard/admin",
        "/control", "/controlpanel",
        "/cpanel", "/admin-panel",
        "/_admin",
    ]
    findings = []
    for path in admin_paths:
        url = urljoin(base_url, path)
        try:
            res = await client.get(url, follow_redirects=False)
            # 200 means open, 403 means server knows about it
            # We only care if they return a page (not redirect to login)
            if res.status_code == 200:
                content = res.text.lower()
                if _is_spa_fallback(content, spa_baseline):
                    continue
                if "<html" in content and ("admin" in content or "dashboard" in content or "manage" in content or "panel" in content):
                    findings.append({
                        "id": f"admin_panel_open_{path.strip('/').replace('/', '_')}",
                        "title": f"Admin Panel Accessible Without Auth: {path}",
                        "severity": "critical",
                        "category": "Missing Authentication",
                        "technical_detail": (
                            f"Admin path '{path}' returned HTTP 200 without requiring authentication. "
                            "The page appears to contain admin-related content."
                        ),
                        "business_impact": (
                            "Your admin panel is open to the public internet. "
                            "Anyone can access it without logging in — no hacking required. "
                            "Add authentication middleware to ALL admin routes immediately."
                        ),
                        "location": url,
                        "evidence": f"HTTP 200 at {url}, content contains admin keywords",
                        "fix_available": False,
                        "fix_code": None
                    })
        except Exception:
            pass
    return findings


async def probe_swagger_docs(
    client: httpx.AsyncClient,
    base_url: str,
    spa_baseline: Any = _UNSET,
) -> Dict[str, Any]:
    """Check if Swagger/OpenAPI API documentation is publicly accessible in production."""
    if spa_baseline is _UNSET:
        spa_baseline = await _get_spa_baseline(client, base_url)
    swagger_paths = [
        "/swagger.json", "/openapi.json",
        "/api-docs", "/api-docs/",
        "/swagger-ui", "/swagger-ui.html",
        "/docs", "/redoc",
        "/v1/docs", "/api/v1/docs",
    ]
    for path in swagger_paths:
        url = urljoin(base_url, path)
        try:
            res = await client.get(url, follow_redirects=True)
            if res.status_code == 200:
                content = res.text.lower()
                if _is_spa_fallback(content, spa_baseline):
                    continue
                ctype = res.headers.get("content-type", "").lower()
                is_spec_doc = (
                    ("json" in ctype or "yaml" in ctype or path.endswith(".json"))
                    and ('"openapi"' in content or '"swagger"' in content or "openapi:" in content or "swagger:" in content)
                    and ('"paths"' in content or "paths:" in content)
                )
                is_swagger_ui = (
                    "swagger-ui" in content
                    or "swaggeruibundle" in content
                    or "redoc.standalone" in content
                    or "<redoc" in content
                )
                if is_spec_doc or is_swagger_ui:
                    return {
                        "id": "swagger_docs_exposed",
                        "title": f"API Documentation Publicly Exposed: {path}",
                        "severity": "high",
                        "category": "Information Disclosure",
                        "technical_detail": (
                            f"Swagger/OpenAPI documentation found at {url}. "
                            "This exposes a complete map of all API endpoints, parameters, request/response schemas, "
                            "and authentication requirements."
                        ),
                        "business_impact": (
                            "Attackers get a full blueprint of your API for free — every endpoint, "
                            "every parameter, every data structure. This dramatically accelerates targeted attacks. "
                            "Disable Swagger UI in production or protect it behind authentication."
                        ),
                        "location": url,
                        "evidence": f"HTTP 200 with API documentation content at {url}",
                        "fix_available": False,
                        "fix_code": None
                    }
        except Exception:
            pass
    return None


async def probe_debug_endpoints(
    client: httpx.AsyncClient,
    base_url: str,
    spa_baseline: Any = _UNSET,
) -> Dict[str, Any]:
    """Check for exposed debug and diagnostic endpoints."""
    if spa_baseline is _UNSET:
        spa_baseline = await _get_spa_baseline(client, base_url)
    debug_paths = [
        "/phpinfo.php", "/info.php",
        "/server-status", "/server-info",
        "/_debug", "/_debug/",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/beans",
        "/__debug__", "/.well-known/security.txt",
        "/debug", "/debug/vars",
        "/metrics", "/health",
        "/status",
    ]
    high_risk = ["/phpinfo.php", "/info.php", "/actuator/env", "/_debug", "/__debug__", "/debug/vars"]

    for path in debug_paths:
        url = urljoin(base_url, path)
        try:
            res = await client.get(url, follow_redirects=True)
            if res.status_code == 200:
                content = res.text.lower()
                if len(content) < 20 or _is_spa_fallback(content, spa_baseline):
                    continue

                is_html = "<html" in content
                is_debug = (
                    "phpinfo()" in content
                    or ("php version" in content and "configuration" in content)
                    or ("apache server status" in content)
                    or ("server software" in content and ("server_addr" in content or "php" in content or not is_html))
                    or ('"propertysources"' in content)
                    or ('"beans"' in content and ('"contexts"' in content or '"scope"' in content))
                    or ("classpath" in content and ("java.class.path" in content or not is_html))
                    or ("environment" in content and "path" in content and not is_html)
                    or ("stacktrace" in content or "traceback (most recent call last)" in content)
                    or ("cmdline" in content and "memstats" in content)
                    or ("heap" in content and "memory" in content and (not is_html or "actuator" in path or "debug" in path))
                )

                severity = "critical" if path in high_risk else "medium"

                if is_debug:
                    return {
                        "id": f"debug_endpoint_exposed_{path.strip('/').replace('/', '_')}",
                        "title": f"Debug Endpoint Exposed: {path}",
                        "severity": severity,
                        "category": "Information Disclosure",
                        "technical_detail": (
                            f"Debug/diagnostic endpoint '{path}' is publicly accessible and "
                            "returning detailed server information."
                        ),
                        "business_impact": (
                            "Debug endpoints expose server version, file paths, environment variables, "
                            "and internal configuration — giving attackers a detailed map of your infrastructure. "
                            "These should be disabled or restricted to internal IPs only in production."
                        ),
                        "location": url,
                        "evidence": f"HTTP 200 with debug content at {url}",
                        "fix_available": False,
                        "fix_code": None
                    }
        except Exception:
            pass
    return None


async def probe_git_directory(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check if .git directory is exposed — allows full source code download."""
    git_head_url = urljoin(base_url, "/.git/HEAD")
    try:
        res = await client.get(git_head_url, follow_redirects=True)
        if res.status_code == 200:
            content = res.text.strip()
            # .git/HEAD contains "ref: refs/heads/main" or a commit hash
            if content.startswith("ref:") or (len(content) == 40 and all(c in "0123456789abcdef" for c in content)):
                return {
                    "id": "git_directory_exposed",
                    "title": "Git Repository Directory Exposed",
                    "severity": "critical",
                    "category": "Information Disclosure",
                    "technical_detail": (
                        f"The .git directory is publicly accessible at {git_head_url}. "
                        f"HEAD content: '{content[:50]}'. "
                        "Attackers can reconstruct the entire git history using tools like git-dumper."
                    ),
                    "business_impact": (
                        "Your ENTIRE source code history is downloadable by anyone — "
                        "including every secret, password, and API key that was EVER committed, "
                        "even if deleted in a later commit. This is one of the most severe leaks possible. "
                        "Block access to /.git/ in your web server configuration immediately."
                    ),
                    "location": git_head_url,
                    "evidence": f"HTTP 200 at {git_head_url}, content: {content[:60]}",
                    "fix_available": False,
                    "fix_code": None
                }
    except Exception:
        pass
    return None


async def probe_directory_listing(client: httpx.AsyncClient, base_url: str) -> Dict[str, Any]:
    """Check if directory listing is enabled on the web server."""
    # Check common directories that might have listing enabled
    test_paths = ["/static/", "/assets/", "/public/", "/files/", "/uploads/"]
    for path in test_paths:
        url = urljoin(base_url, path)
        try:
            res = await client.get(url, follow_redirects=True)
            if res.status_code == 200:
                content = res.text.lower()
                # Apache/nginx directory listing signatures
                is_listing = (
                    "index of" in content or
                    "directory listing" in content or
                    ("<a href=" in content and ("parent directory" in content or "../" in content))
                )
                if is_listing:
                    return {
                        "id": "directory_listing_enabled",
                        "title": f"Directory Listing Enabled: {path}",
                        "severity": "high",
                        "category": "Information Disclosure",
                        "technical_detail": (
                            f"Web server is returning a directory index for {url}. "
                            "This means the server lists all files in the directory like a file browser."
                        ),
                        "business_impact": (
                            "Attackers can browse all your files and downloads them directly. "
                            "User uploads, configuration files, and internal documents become fully public. "
                            "Disable directory listing in your web server config."
                        ),
                        "location": url,
                        "evidence": f"HTTP 200 with directory index content at {url}",
                        "fix_available": False,
                        "fix_code": None
                    }
        except Exception:
            pass
    return None


async def probe_cookie_security(client: httpx.AsyncClient, base_url: str) -> List[Dict[str, Any]]:
    """Check if session cookies are missing security flags."""
    findings = []
    try:
        res = await client.get(base_url, follow_redirects=True)
        set_cookie_headers = res.headers.get_list("set-cookie") if hasattr(res.headers, 'get_list') else []

        # httpx stores multiple values differently
        raw_headers = res.headers.multi_items()
        cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]

        for cookie in cookies:
            cookie_lower = cookie.lower()
            name = cookie.split("=")[0].strip()
            name_lower = name.lower()

            # Check RFC 6265bis cookie prefix & SameSite=None rules on any cookie
            has_secure = bool(re.search(r";\s*secure\b", cookie_lower))
            has_samesite_none = bool(re.search(r";\s*samesite\s*=\s*none\b", cookie_lower))
            has_path_root = bool(re.search(r";\s*path\s*=\s*/(?:\s*;|\s*$)", cookie_lower))
            has_domain = bool(re.search(r";\s*domain\s*=", cookie_lower))

            if has_samesite_none and not has_secure:
                findings.append({
                    "id": "cookie_samesite_none_insecure",
                    "title": f"Cookie Sets SameSite=None Without Secure Flag: {name}",
                    "severity": "high",
                    "category": "Cookie Security",
                    "technical_detail": f"Cookie '{name}' sets SameSite=None without the Secure attribute.",
                    "business_impact": "Browsers reject SameSite=None cookies lacking Secure or expose cross-site cookies over plaintext HTTP.",
                    "location": base_url,
                    "evidence": f"Set-Cookie: {cookie[:100]}",
                    "fix_available": False,
                    "fix_code": None,
                })

            if name.startswith("__Host-") and (not has_secure or not has_path_root or has_domain):
                findings.append({
                    "id": "cookie_invalid_host_prefix",
                    "title": f"__Host- Cookie Prefix Misconfigured: {name}",
                    "severity": "medium",
                    "category": "Cookie Security",
                    "technical_detail": f"Cookie '{name}' uses __Host- prefix but violates RFC requirements (needs Secure, Path=/, and no Domain attribute).",
                    "business_impact": "Improperly configured __Host- cookies are rejected by modern browsers or may weaken host-locked cookie guarantees.",
                    "location": base_url,
                    "evidence": f"Set-Cookie: {cookie[:100]}",
                    "fix_available": False,
                    "fix_code": None,
                })
            elif name.startswith("__Secure-") and not has_secure:
                findings.append({
                    "id": "cookie_invalid_secure_prefix",
                    "title": f"__Secure- Cookie Prefix Missing Secure Flag: {name}",
                    "severity": "medium",
                    "category": "Cookie Security",
                    "technical_detail": f"Cookie '{name}' uses __Secure- prefix without the Secure attribute.",
                    "business_impact": "Modern browsers reject __Secure- cookies sent without Secure, breaking session integrity.",
                    "location": base_url,
                    "evidence": f"Set-Cookie: {cookie[:100]}",
                    "fix_available": False,
                    "fix_code": None,
                })

            # Skip obvious non-secret UI/preference cookies even if they contain "user"
            if any(pref in name_lower for pref in (
                "theme", "lang", "locale", "pref", "consent", "timezone", "currency", "dismiss", "onboarding"
            )):
                continue

            # Only flag session-like cookies
            is_session_cookie = any(
                kw in name_lower
                for kw in ["session", "token", "auth", "sid", "user", "jwt", "access", "refresh"]
            )
            if not is_session_cookie:
                continue

            is_csrf_cookie = "csrf" in name_lower or "xsrf" in name_lower
            missing_flags = []
            # Double-submit CSRF cookies are intentionally readable by browser JS
            if not is_csrf_cookie and "httponly" not in cookie_lower:
                missing_flags.append("HttpOnly")
            if "secure" not in cookie_lower and base_url.startswith("https"):
                missing_flags.append("Secure")
            if "samesite" not in cookie_lower:
                missing_flags.append("SameSite")

            if missing_flags:
                findings.append({
                    "id": f"cookie_missing_flags_{name}",
                    "title": f"Session Cookie Missing Security Flags: {name}",
                    "severity": "high",
                    "category": "Cookie Security",
                    "technical_detail": (
                        f"Cookie '{name}' is missing security flags: {', '.join(missing_flags)}. "
                        f"Full Set-Cookie: {cookie[:120]}"
                    ),
                    "business_impact": (
                        f"Missing {', '.join(missing_flags)} on session cookie '{name}': "
                        "HttpOnly prevents JavaScript from stealing cookies in XSS attacks. "
                        "Secure prevents sending cookies over HTTP. "
                        "SameSite prevents cross-site request forgery. "
                        "All three should be set on every session cookie."
                    ),
                    "location": base_url,
                    "evidence": f"Set-Cookie: {cookie[:100]}",
                    "fix_available": False,
                    "fix_code": None
                })
    except Exception:
        pass
    return findings
