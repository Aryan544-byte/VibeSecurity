import asyncio

import httpx
import pytest

from scanner.url_scanner import _filter_url_false_positives, run_url_scan
from utils.net_guard import BlockedTargetError, GuardedAsyncClient, is_public_url


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:8000/", "http://localhost/", "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/", "http://192.168.1.1/", "http://[::1]/", "http://2130706433/",
    "http://[::ffff:127.0.0.1]/", "http://0.0.0.0/", "file:///etc/passwd", "http://",
])
def test_internal_targets_are_not_public(url):
    assert not is_public_url(url)


def test_public_address_is_allowed():
    assert is_public_url("https://8.8.8.8/")


def test_scan_of_internal_target_is_refused():
    assert asyncio.run(run_url_scan("http://127.0.0.1:8000"))["status"] == "failed"


def test_client_blocks_a_redirect_to_an_internal_address():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://127.0.0.1/secret"})

    async def go():
        async with GuardedAsyncClient(transport=httpx.MockTransport(handler)) as client:
            await client.get("http://8.8.8.8/", follow_redirects=True)

    with pytest.raises(BlockedTargetError):
        asyncio.run(go())


def test_vendor_script_suspected_finding_is_downgraded_while_observed_kept():
    findings = [
        {
            "id": "js_dom_xss_innerhtml",
            "severity": "high",
            "category": "Cross-Site Scripting (XSS)",
            "verification": "suspected",
            "location": "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "evidence": ".innerHTML=t",
        },
        {
            "id": "no_sri",
            "severity": "medium",
            "category": "Missing Security Header",
            "verification": "observed",
            "location": "https://example.com/",
            "evidence": "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
        },
    ]
    out, stats = _filter_url_false_positives(findings)
    assert stats["vendor_downgraded"] == 1
    assert out[0]["severity"] == "info"
    assert out[0]["ai_false_positive"] is True
    assert out[1]["severity"] == "medium"


def test_hybrid_meta_downgrades_low_probability_suspected_finding():
    class FakeHybrid:
        def classify(self, **kwargs):
            return {"available": True, "track": "tabular", "vulnerability_probability": 0.12}

    sources = {
        "app.js": "function renderLabel(el, text) { el.textContent = String(text || ''); return el; }"
    }
    findings = [
        {
            "id": "js_dom_xss_innerhtml",
            "severity": "high",
            "category": "Cross-Site Scripting (XSS)",
            "verification": "suspected",
            "location": "app.js",
            "evidence": "el.textContent = String(text",
        },
        {
            "id": "js_eval_with_fromcharcode",
            "severity": "critical",
            "category": "Obfuscation",
            "verification": "suspected",
            "location": "app.js",
            "evidence": "el.textContent = String(text",
        },
    ]
    out, stats = _filter_url_false_positives(findings, model_sources=sources, hybrid_clf=FakeHybrid())
    assert stats["ml_downgraded"] == 1
    assert out[0]["severity"] == "info"
    assert out[0]["ai_false_positive"] is True
    assert out[1]["severity"] == "critical"


def test_hybrid_meta_preserves_high_probability_finding():
    class FakeHybrid:
        def classify(self, **kwargs):
            return {"available": True, "track": "tabular", "vulnerability_probability": 0.72}

    sources = {
        "app.js": "function runQuery(db, id) { return db.execute('SELECT * FROM users WHERE id=' + id); }"
    }
    findings = [
        {
            "id": "js_sql_concat",
            "severity": "high",
            "category": "SQL Injection",
            "verification": "suspected",
            "location": "app.js",
            "evidence": "SELECT * FROM users WHERE id=",
        }
    ]
    out, stats = _filter_url_false_positives(findings, model_sources=sources, hybrid_clf=FakeHybrid())
    assert stats["ml_downgraded"] == 0
    assert out[0]["severity"] == "high"


def test_kb_header_signatures_do_not_false_trigger_when_headers_present(tmp_path):
    from ai.vuln_knowledge_base import VulnKnowledgeBase

    kb = VulnKnowledgeBase(db_path=str(tmp_path / "kb.db"))
    secure_headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "content-type": "text/html; charset=utf-8",
    }
    hits = {f["id"] for f in kb.scan_content(headers=secure_headers)}
    assert "KB-MISC-008" not in hits
    assert "KB-MISC-009" not in hits
    assert "KB-MISC-011" not in hits
    assert "KB-CLICK-001" not in hits


def test_kb_header_signatures_fire_only_when_header_actually_missing(tmp_path):
    from ai.vuln_knowledge_base import VulnKnowledgeBase

    kb = VulnKnowledgeBase(db_path=str(tmp_path / "kb.db"))
    incomplete_headers = {
        "server": "cloudflare",
        "content-type": "text/html; charset=utf-8",
    }
    hits = {f["id"] for f in kb.scan_content(headers=incomplete_headers)}
    assert {"KB-MISC-009", "KB-MISC-011", "KB-CLICK-001"} <= hits
