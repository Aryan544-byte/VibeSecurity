import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import api.ownership as ownership
import api.routes
import scanner.url_scanner as url_scanner
from api import limiter
from main import app

SECRET = "test-ownership-secret-0123456789"


@pytest.fixture(autouse=True)
def configured(monkeypatch, tmp_path):
    monkeypatch.setenv("OWNERSHIP_SECRET", SECRET)
    monkeypatch.setenv("AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    limiter._request_history.clear()


def site(monkeypatch, routes):
    real = ownership.GuardedAsyncClient

    def handler(request):
        status, body, headers = routes.get(request.url.path, (404, "", {}))
        return httpx.Response(status, text=body, headers=headers)

    monkeypatch.setattr(ownership, "_client", lambda: real(
        transport=httpx.MockTransport(handler), follow_redirects=False))


def proof(user="u1", url="https://8.8.8.8/"):
    return asyncio.run(ownership.find_proof(user, url))


def test_token_is_per_user_and_per_host():
    token = ownership.token_for("u1", "a.example")
    assert token != ownership.token_for("u2", "a.example")
    assert token != ownership.token_for("u1", "b.example")


def test_no_secret_means_nobody_is_verified(monkeypatch):
    monkeypatch.setenv("OWNERSHIP_SECRET", "")
    assert ownership.token_for("u1", "a.example") is None


def test_file_and_head_meta_prove_ownership(monkeypatch):
    token = ownership.token_for("u1", "8.8.8.8")
    site(monkeypatch, {ownership.FILE_PATH: (200, token + "\n", {})})
    assert proof() == "file"
    page = f'<html><head><meta name="vibesecurity-verify" content="{token}"></head></html>'
    site(monkeypatch, {"/": (200, page, {})})
    assert proof() == "meta"
    assert proof(user="someone-else") is None


@pytest.mark.parametrize("routes", [
    {},
    {ownership.FILE_PATH: (302, "", {"location": "https://attacker.example/token"})},
])
def test_missing_or_redirected_proof_fails(monkeypatch, routes):
    site(monkeypatch, routes)
    assert proof() is None


def test_a_comment_containing_the_tag_is_not_proof(monkeypatch):
    token = ownership.token_for("u1", "8.8.8.8")
    body = f'<head></head><body><div><meta name="vibesecurity-verify" content="{token}"></div></body>'
    site(monkeypatch, {"/": (200, body, {})})
    assert proof() is None


def test_dns_txt_record_proves_ownership(monkeypatch):
    token = ownership.token_for("u1", "shop.example.com")
    asked = []

    async def records(name):
        asked.append(name)
        return ["v=spf1 -all", token]

    monkeypatch.setattr(ownership, "_txt_records", records)
    assert proof(url="https://shop.example.com/") == "dns"
    assert asked == ["_vibesecurity.shop.example.com"]


def test_another_users_dns_record_is_not_proof(monkeypatch):
    other = ownership.token_for("u2", "shop.example.com")

    async def records(name):
        return [other]

    monkeypatch.setattr(ownership, "_txt_records", records)
    site(monkeypatch, {})
    assert proof(url="https://shop.example.com/") is None


def test_ip_addresses_have_no_dns_proof():
    assert ownership.dns_name("8.8.8.8") is None
    assert ownership.dns_name("8.8.8.8:8443") is None
    assert ownership.dns_name("[2001:db8::1]") is None
    assert ownership.dns_name("example.com:8443") == "_vibesecurity.example.com"


def fake_scan(monkeypatch):
    seen = []

    async def run(url, active=False):
        seen.append(active)
        return {"scan_id": "s", "url": url, "status": "complete", "risk_score": 0, "risk_level": "clean",
                "findings": [], "total_critical": 0, "total_high": 0, "total_medium": 0, "total_low": 0,
                "scan_duration_seconds": 0.0, "js_bundles_scanned": 0, "endpoints_discovered": 0,
                "supabase_detected": False, "scan_mode": "active" if active else "passive"}

    monkeypatch.setattr(api.routes, "run_url_scan", run)
    return seen


def signed_in(monkeypatch):
    async def user(request):
        return {"id": "u1", "email": "me@example.com"}

    monkeypatch.setattr(api.routes, "require_user", user)


def scan():
    return TestClient(app).post("/api/v1/scan/url", json={"url": "https://8.8.8.8"})


def test_anonymous_visitors_only_get_passive_scans(monkeypatch):
    seen = fake_scan(monkeypatch)
    assert scan().json()["scan_mode"] == "passive" and seen == [False]


def test_signed_in_without_proof_is_still_passive(monkeypatch, tmp_path):
    seen = fake_scan(monkeypatch)
    signed_in(monkeypatch)
    site(monkeypatch, {})
    assert scan().json()["scan_mode"] == "passive" and seen == [False]
    assert not (tmp_path / "audit.jsonl").exists()


def test_proven_owner_gets_an_active_scan_that_is_logged(monkeypatch, tmp_path):
    seen = fake_scan(monkeypatch)
    signed_in(monkeypatch)
    site(monkeypatch, {ownership.FILE_PATH: (200, ownership.token_for("u1", "8.8.8.8"), {})})
    assert scan().json()["scan_mode"] == "active" and seen == [True]
    entry = json.loads((tmp_path / "audit.jsonl").read_text())
    assert entry["user_id"] == "u1" and entry["proof"] == "file"


def test_passive_scan_runs_no_active_probe(monkeypatch):
    async def forbidden(*args, **kwargs):
        raise AssertionError("an active probe ran during a passive scan")

    async def bundles(url):
        return {"js_content": "fetch('/api/users'); supabase.from('profiles')", "bundle_urls": [],
                "response_headers": {}, "error": None}

    async def nothing(*args, **kwargs):
        return []

    for name in ("run_rls_scan", "run_active_probes", "audit_cloud_storage",
                 "run_vulnerability_scans", "run_sca_scan"):
        monkeypatch.setattr(url_scanner, name, forbidden)

    async def rate(endpoints, url):
        assert endpoints == [], "rate probing ran during a passive scan"
        return []

    monkeypatch.setattr(url_scanner, "probe_rate_limits", rate)
    monkeypatch.setattr(url_scanner, "fetch_bundles", bundles)
    monkeypatch.setattr(url_scanner, "run_passive_probes", nothing)
    monkeypatch.setattr(url_scanner, "run_passive_checks", nothing)
    monkeypatch.setattr(url_scanner, "check_ai_available", lambda: asyncio.sleep(0, result=False))
    monkeypatch.setattr("api.ai_routes._ai_engine", None)
    monkeypatch.setattr("api.ai_routes.get_ai_engine", lambda: (_ for _ in ()).throw(RuntimeError("skip")))
    result = asyncio.run(url_scanner.run_url_scan("https://8.8.8.8"))
    assert result["scan_mode"] == "passive"


def test_benchmark_has_not_got_worse():
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sys.path.append(str(root / "benchmarks"))
    import run as benchmark

    baseline = json.loads((root / "benchmarks" / "baseline.json").read_text())
    now = benchmark.evaluate(benchmark.load_cases())
    assert now["combined"]["detection_rate"] >= baseline["combined"]["detection_rate"]
    assert now["combined"]["false_alarm_rate"] <= baseline["combined"]["false_alarm_rate"]
