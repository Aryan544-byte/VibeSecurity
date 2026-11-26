"""Tests for website source-code analysis, source-map recovery, new checks, and bug fixes."""
import asyncio
import base64
import json

import httpx
import pytest

import scanner.js_source_analyzer as jsa
import scanner.repo_scanner as repo_scanner
import scanner.sca_scanner as sca_scanner
import scanner.vulnerability_scanner as vs
from scanner.active_prober import probe_common_path, probe_source_map
from scanner.bundle_fetcher import extract_inline_scripts, extract_js_urls
from scanner.code_analyzer import analyze_api_route
from scanner.secret_scanner import scan_for_secrets


def test_code_analyzer_redos_does_not_emit_api_looks_ok():
    code = "app.get('/search', requireAuth, (req, res) => { const re = new RegExp(req.query.q); res.json({ ok: !!re }); });"
    ids = {f["id"] for f in analyze_api_route(code)}
    assert "redos_user_pattern" in ids
    assert "api_looks_ok" not in ids

    clean = "const x = 1 + 2;"
    assert [f["id"] for f in analyze_api_route(clean)] == ["api_looks_ok"]


def test_secret_scanner_new_patterns():
    # Build tokens dynamically so no secret-like literal sits in source
    db_uri = "postgres://admin:Sup3rS3cretPass@db.example.com:5432/prod"
    whsec = "whsec_" + "A1b2C3d4" * 4
    gsk = "gsk_" + "Xy98Zw76" * 4
    resend = "re_" + "Ab12Cd34_" + "Ef56Gh78Ij90"
    slack = "https://hooks.slack.com/services/T1234567/B1234567/" + "aBcDeFgHiJkLmNoP"
    sample = "\n".join([db_uri, whsec, gsk, resend, slack])
    ids = {f["pattern_id"] for f in scan_for_secrets(sample, "app.js")}
    assert {
        "database_connection_string",
        "stripe_webhook_secret",
        "groq_api_key",
        "resend_api_key",
        "slack_webhook_url",
    } <= ids


def test_js_source_analyzer_detects_client_vulns_without_vendor_false_positives():
    vuln_js = """
    const params = new URLSearchParams(location.search);
    document.getElementById('out').innerHTML = params.get('q');
    localStorage.setItem('access_token', token);
    window.addEventListener('message', (event) => { eval(event.data.cmd); });
    const resetOtp = Math.random().toString(36);
    window.location.href = searchParams.get('next');
    const claim = jwt.decode(tok);
    const admin_password = "password123";
    console.log("debug", password);
    fetch("http://192.168.1.50:8080/internal");
    """
    ids = {f["id"] for f in jsa.analyze_js_source(vuln_js, "https://app.example.com/main.js", "https://app.example.com")}
    assert {
        "js_dom_xss_url_sink",
        "js_localstorage_auth_token",
        "js_postmessage_no_origin",
        "js_eval_dynamic",
        "js_math_random_security",
        "js_client_open_redirect",
        "js_jwt_decode_no_verify",
        "js_hardcoded_credentials",
        "js_sensitive_data_logged",
        "js_hardcoded_internal_url",
    } <= ids

    # Clean React/vendor-like code must NOT trigger false positives
    clean_react_bundle = """
    /* react-dom */
    export default function PricingPage() { return null; }
    console.error('Warning: Each child in a list should have a unique "key" prop.');
    window.addEventListener('message', performWorkUntilDeadline, false);
    const desc = { dangerouslySetInnerHTML: "dangerouslySetInnerHTML" };
    """ + (" " * 45_000)
    clean_ids = {f["id"] for f in jsa.analyze_js_source(clean_react_bundle, "https://app.example.com/react-dom.js", "https://app.example.com")}
    assert clean_ids == set()


def test_html_source_analysis_detects_next_data_and_http_forms():
    html = """
    <html><body>
      <!-- TODO: password = admin12345 -->
      <form action="http://example.com/login" method="POST">
        <input type="password" name="pw">
      </form>
      <script id="__NEXT_DATA__" type="application/json">
        {"props": {"pageProps": {"user": {"email": "a@b.com", "passwordHash": "$2b$12$abc"}}}}
      </script>
    </body></html>
    """
    ids = {f["id"] for f in jsa.analyze_html_source(html, "http://example.com/login")}
    assert {
        "next_data_sensitive_leak",
        "insecure_http_form_action",
        "password_field_over_http",
        "html_sensitive_comment",
    } <= ids


def test_inline_and_exposed_sourcemap_code_analysis(monkeypatch):
    source_code = (
        "export default async function handler(req, res) {\n"
        "  const rows = db.query('SELECT * FROM users WHERE id=' + req.query.id);\n"
        "  return res.json(rows);\n"
        "}\n"
    )
    sourcemap = json.dumps({
        "version": 3,
        "sources": ["webpack:///./src/pages/api/users.ts", "webpack:///./node_modules/react/index.js"],
        "sourcesContent": [source_code, "module.exports = {};"],
        "mappings": "AAAA",
    })
    encoded = base64.b64encode(sourcemap.encode()).decode()

    # 1. Passive inline source map decoding
    bundle_data_passive = {
        "html_content": "",
        "bundle_files": {"https://app.test/a.js": f"console.log(1);\n//# sourceMappingURL=data:application/json;base64,{encoded}"},
        "bundle_urls": ["https://app.test/a.js"],
        "inline_scripts": [],
        "js_content": "",
    }
    res_passive = asyncio.run(jsa.run_website_source_analysis("https://app.test", bundle_data_passive, active=False))
    assert res_passive["recovered_source_files"] == 1
    assert any("users.ts" in f["title"] or "api_no_auth" in f["id"] or "sql" in f["id"] for f in res_passive["findings"])

    # 2. Active .js.map fetch (using 8.8.8.8 with MockTransport so GuardedAsyncClient's public IP check passes)
    real = jsa.GuardedAsyncClient
    monkeypatch.setattr(
        jsa,
        "GuardedAsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, text=sourcemap) if r.url.path.endswith(".map") else httpx.Response(404)
        ), **kw),
    )
    bundle_data_active = {
        "html_content": "",
        "bundle_files": {"https://8.8.8.8/app.js": "console.log(1);\n//# sourceMappingURL=app.js.map"},
        "bundle_urls": ["https://8.8.8.8/app.js"],
        "inline_scripts": [],
        "js_content": "",
    }
    res_active = asyncio.run(jsa.run_website_source_analysis("https://8.8.8.8", bundle_data_active, active=True))
    assert res_active["recovered_source_files"] == 1
    assert "https://8.8.8.8/app.js.map" in res_active["exposed_sourcemaps_parsed"]


def test_bundle_fetcher_extraction_helpers():
    html = """
    <html>
      <head>
        <link rel="modulepreload" href="/assets/chunk-123.js">
        <script type="application/ld+json">{"@type": "WebSite", "long": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}</script>
        <script>const inlineSecretCheck = "hello world from inline script block";</script>
      </head>
      <body><script type="module" src="/assets/index.mjs?v=2"></script></body>
    </html>
    """
    urls = extract_js_urls(html, "https://site.test/app")
    assert "https://site.test/assets/index.mjs?v=2" in urls
    assert "https://site.test/assets/chunk-123.js" in urls

    inline = extract_inline_scripts(html)
    assert len(inline) == 1 and "inlineSecretCheck" in inline[0]


def test_new_vulnerability_scanner_probes():
    async def run_all():
        # Cache-Control check
        cc_hit = await vs.probe_cache_control({"Set-Cookie": "sid=123"})
        cc_ok = await vs.probe_cache_control({"Set-Cookie": "sid=123", "Cache-Control": "no-store"})
        assert cc_hit and cc_hit["id"] == "missing_cache_control"
        assert cc_ok is None

        # Host header, HTTP redirect, reflected XSS
        def handler(req: httpx.Request):
            if req.headers.get("x-forwarded-host") == "evil-vibeguard-test.com":
                return httpx.Response(302, headers={"Location": "https://evil-vibeguard-test.com/reset"})
            if req.url.scheme == "http":
                return httpx.Response(200, text="<html>plain http</html>")
            if "q" in req.url.params:
                return httpx.Response(200, text=f"<div>{req.url.params['q']}</div>", headers={"content-type": "text/html"})
            return httpx.Response(200, text="ok")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            hhi = await vs.probe_host_header_injection(client, "https://site.test")
            http_redir = await vs.probe_http_redirect(client, "https://site.test")
            rxss = await vs.probe_reflected_xss(client, "https://site.test")
            assert hhi and hhi["id"] == "host_header_injection"
            assert http_redir and http_redir["id"] == "http_no_https_redirect"
            assert rxss and rxss["id"] == "reflected_xss_confirmed"

    asyncio.run(run_all())


def test_active_prober_common_paths_and_query_sourcemap():
    async def run():
        def handler(req: httpx.Request):
            if req.url.path == "/docker-compose.yml":
                return httpx.Response(200, text="services:\n  web:\n    image: node:20\n")
            if req.url.path == "/backup.sql":
                return httpx.Response(200, text="CREATE TABLE users (id int);")
            if req.url.path == "/assets/app.js.map":
                return httpx.Response(200, headers={"content-type": "application/json"})
            return httpx.Response(200, text="<html><body>SPA fallback</body></html>")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            dc = await probe_common_path(client, "https://site.test", "/docker-compose.yml")
            sql = await probe_common_path(client, "https://site.test", "/backup.sql")
            spa = await probe_common_path(client, "https://site.test", "/.env")
            sm = await probe_source_map(client, "https://site.test/assets/app.js?v=42")
            assert dc and dc["id"] == "common_path_exposure"
            assert sql and sql["id"] == "common_path_exposure"
            assert spa is None
            assert sm and sm["location"] == "https://site.test/assets/app.js.map"

    asyncio.run(run())


def test_sca_severity_and_s3_precedence():
    assert sca_scanner._get_osv_severity({"database_specific": {"severity": "CRITICAL"}}) == "critical"
    assert sca_scanner._get_osv_severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}) == "critical"


def test_repo_scanner_reads_sql_and_prioritizes_api(monkeypatch):
    def handler(request: httpx.Request):
        if request.url.host == "api.github.com":
            return httpx.Response(200, json={"tree": [
                {"type": "blob", "path": "api/users.js", "size": 50},
                {"type": "blob", "path": "supabase/schema.sql", "size": 120},
            ]})
        if request.url.path.endswith(".sql"):
            return httpx.Response(200, text="CREATE POLICY open_all ON profiles FOR SELECT USING (true);")
        return httpx.Response(200, text="export const x = 1;")

    real = repo_scanner.GuardedAsyncClient
    monkeypatch.setattr(repo_scanner, "GuardedAsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    result = asyncio.run(repo_scanner.scan_repo("owner/repo"))
    assert result["files_scanned"] == 2
    assert any("rls_using_true" in f["id"] for f in result["findings"])
    assert repo_scanner._file_priority("src/app/api/auth/route.ts") < repo_scanner._file_priority("src/components/ui/button.tsx")


def test_false_positives_on_react_vite_csp_and_doc_samples_are_suppressed(tmp_path):
    from ai.vuln_ai_engine import VulnAIEngine
    from scanner.endpoint_discovery import discover_endpoints

    # 1. CSP with 'unsafe-inline' only in style-src and data: only in img-src/font-src must NOT trigger weak script-src
    safe_headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self' https://pagead2.googlesyndication.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data: blob:; font-src 'self' https://fonts.gstatic.com data:;"
        )
    }
    weak_headers = {"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' data:"}
    assert asyncio.run(vs.probe_csp_quality(safe_headers)) is None
    assert asyncio.run(vs.probe_csp_quality(weak_headers))["id"] == "csp_quality_weak"

    # 2. Minified React/Vite bundle constructs (react-dom, next-themes, @supabase/realtime-js worker, unicode regex, codeSamples)
    minified_bundle = (
        "var pi='_reactListening'+Math.random().toString(36).slice(2);"
        "if(e==='http://www.w3.org/2000/svg'||'innerHTML'in e)e.innerHTML=t;"
        "else{e=c.createElement('div');e.innerHTML='<script><\\/script>';}"
        "var n=Object.getOwnPropertyDescriptor(e.constructor.prototype,t);"
        "var x=F.createElement('script',{nonce:c,dangerouslySetInnerHTML:{__html:p}});"
        "var u=/[\\u00C0-\\u00D6\\u00D8-\\u00F6\\u00F8-\\u02FF\\u0370-\\u037D]/;"
        "var kp=(e)=>e===13?'Enter':String.fromCharCode(e);"
        + ("a=1;" * 1500)
        + "var fn=Function('return this');"
        + "const HEARTBEAT_INTERVAL=25e3;const ap=`addEventListener(\"message\", (e) => { if (e.data.event === \"start\") { setInterval(() => postMessage({ event: \"keepAlive\" }), e.data.interval); } });`;"
        + "const CWE_INFO={'CWE-89':{suggestedFix:`// SAFE:\nconst {data}=await supabase.from('users').select('*').eq('id',req.query.id);`},'CWE-312':{code:`element.innerHTML = req.body.userInput;\nlocalStorage.setItem(\"token\", jwt);`}};"
    )
    assert jsa.analyze_js_source(minified_bundle, "https://app.example.com/assets/index.js", "https://app.example.com") == []
    assert discover_endpoints(minified_bundle)["supabase_tables"] == []

    engine = VulnAIEngine(data_dir=str(tmp_path))
    ai_res = asyncio.run(engine.full_analysis(
        code=None,
        url="https://app.example.com",
        headers=safe_headers,
        js_bundles=[minified_bundle],
        scan_type="web",
    ))
    assert ai_res["findings"] == []


def test_cross_site_false_positive_hardening():
    import base64
    from ai.zero_day_detector import EntropyAnalyzer
    from scanner.active_prober import (
        probe_admin_panels,
        probe_cookie_security,
        probe_debug_endpoints,
        probe_js_library_versions,
        probe_swagger_docs,
    )
    from scanner.endpoint_discovery import discover_endpoints

    # 1. SPA catch-all 200 HTML (even containing "dashboard", "API Documentation", "beans", "environment", "path")
    spa_html = (
        "<!doctype html><html><head><title>App Dashboard</title></head>"
        "<body><h1>API Documentation & Coffee Beans Environment Path</h1><div id='root'></div></body></html>"
    )

    async def check_spa_and_real_probes():
        def spa_handler(req: httpx.Request):
            if req.url.path == "/docs":
                return httpx.Response(200, text="<html><body><h1>Public API Documentation</h1></body></html>")
            if req.url.path == "/assets/safe-bundle.js":
                return httpx.Response(200, text="/* lodash@4.17.21 */\nexport const ok = 1;")
            if req.url.path == "/assets/vuln-bundle.js":
                return httpx.Response(200, text="/* lodash@4.17.15 */\nexport const old = 1;")
            if req.url.path == "/":
                return httpx.Response(
                    200,
                    text="ok",
                    headers=[
                        ("set-cookie", "user_theme=dark; Path=/"),
                        ("set-cookie", "csrftoken=abc123; Secure; SameSite=Lax"),
                    ],
                )
            return httpx.Response(200, text=spa_html)

        async with httpx.AsyncClient(transport=httpx.MockTransport(spa_handler)) as client:
            assert await probe_admin_panels(client, "https://spa.test") == []
            assert await probe_swagger_docs(client, "https://spa.test") is None
            assert await probe_debug_endpoints(client, "https://spa.test") is None
            assert await probe_js_library_versions(client, ["https://spa.test/assets/safe-bundle.js"]) is None
            vuln_lib = await probe_js_library_versions(client, ["https://spa.test/assets/vuln-bundle.js"])
            assert vuln_lib and "lodash v4.17.15" in vuln_lib["title"]
            assert await probe_cookie_security(client, "https://spa.test") == []

        def real_handler(req: httpx.Request):
            if req.url.path == "/admin":
                return httpx.Response(200, text="<html><h1>Admin Dashboard Login</h1></html>")
            if req.url.path == "/openapi.json":
                return httpx.Response(200, json={"openapi": "3.0.0", "paths": {"/users": {}}})
            if req.url.path == "/actuator/env":
                return httpx.Response(200, json={"propertySources": [{"name": "env"}]})
            return httpx.Response(404, text="Not Found")

        async with httpx.AsyncClient(transport=httpx.MockTransport(real_handler)) as client:
            assert len(await probe_admin_panels(client, "https://real.test")) == 1
            assert (await probe_swagger_docs(client, "https://real.test"))["id"] == "swagger_docs_exposed"
            assert "actuator_env" in (await probe_debug_endpoints(client, "https://real.test"))["id"]

        # SSRF route segment matching, internal IP boundary, and public OIDC discovery severity
        def vuln_handler(req: httpx.Request):
            if req.url.path == "/__vibeguard_404_test__":
                return httpx.Response(404, text="Release v10.0.0.1 engine 1.10.0.0.1 not found")
            if req.url.path == "/.well-known/openid-configuration":
                return httpx.Response(200, json={"issuer": "https://auth.example.com", "jwks_uri": "https://auth.example.com/jwks"})
            return httpx.Response(404, text="not found")

        async with httpx.AsyncClient(transport=httpx.MockTransport(vuln_handler)) as client:
            benign_js = 'fetch("/api/nextjs/info"); fetch("/api/linkedin-sync"); fetch("/api/resource");'
            assert await vs.probe_ssrf_endpoints(client, "https://site.test", benign_js) == []
            real_ssrf_js = "fetch('/api/fetch-preview');"
            ssrf_res = await vs.probe_ssrf_endpoints(client, "https://site.test", real_ssrf_js)
            assert ssrf_res and ssrf_res[0]["id"] == "ssrf_potential_endpoints"
            assert await vs.probe_internal_ip_leak(client, "https://site.test") is None
            wk = await vs.probe_wellknown_files(client, "https://site.test")
            assert len(wk) == 1 and wk[0]["severity"] == "info"

    asyncio.run(check_spa_and_real_probes())

    # 2. Non-Supabase .from() calls vs genuine Supabase queries
    non_sb_js = "const a = Array.from('abc'); const b = Buffer.from('utf8'); const c = d3.from('nodes');"
    assert discover_endpoints(non_sb_js)["supabase_tables"] == []
    real_sb_js = "supabase.from('orders'); client.from('profiles').select('*');"
    assert discover_endpoints(real_sb_js)["supabase_tables"] == ["orders", "profiles"]

    # 3. Unrelated HS256 JWTs & kebab identifiers must not trigger secret_scanner, while real role=service_role does
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    unrelated_pay = base64.urlsafe_b64encode(b'{"sub":"123","name":"Alice"}').decode().rstrip("=")
    service_pay = base64.urlsafe_b64encode(b'{"iss":"supabase","role":"service_role"}').decode().rstrip("=")
    fake_tok = f"{hdr}.{unrelated_pay}.sig1234567890"
    svc_tok = f"{hdr}.{service_pay}.sig1234567890"
    assert scan_for_secrets(f"const jwt='{fake_tok}'; const css='mask-abcdefghijklmnopqrstuvwxyz';") == []
    assert any(f["pattern_id"] == "supabase_service_key" for f in scan_for_secrets(f"const k='{svc_tok}';"))

    # 4. DOMPurify sanitization & bundle entropy tolerance
    safe_dom = "el.innerHTML = DOMPurify.sanitize(html);\nconst x = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;"
    assert jsa.analyze_js_source(safe_dom, "https://app.example.com/view.js", "https://app.example.com") == []

    # ~5.7-bit string without eval/atob/fromCharCode should not trip high_entropy_script
    alphabet_57 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
    normal_high_ent = (alphabet_57 * 6)[:300]
    ent = EntropyAnalyzer()
    assert 5.5 <= ent.calculate_entropy(normal_high_ent) < 6.0
    assert not any(f["type"] == "high_entropy_script" for f in ent.detect_obfuscation(normal_high_ent))
    # True random-like >=6.1 bits/char payload IS still detected
    packed_chars = "".join(chr(c) for c in range(33, 126)) * 4
    assert ent.calculate_entropy(packed_chars) >= 6.1
    assert any(f["type"] == "high_entropy_script" for f in ent.detect_obfuscation(packed_chars))
