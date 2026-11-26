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
