"""Login and password-reset endpoints are brute-force targets the generic,
GET-only rate-limit check in rate_prober.py never reaches, since it only
sends GET."""
import asyncio

import httpx

from scanner import rate_prober, verification
from scanner.rate_prober import AUTH_PROBE_COUNT, AUTH_PROBE_PATHS, probe_auth_rate_limit


def run(monkeypatch, handler):
    real = rate_prober.GuardedAsyncClient
    monkeypatch.setattr(rate_prober, "GuardedAsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return asyncio.run(probe_auth_rate_limit("https://example.com"))


def test_an_endpoint_that_never_throttles_is_flagged(monkeypatch):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(401, json={"error": "invalid credentials"})

    findings = run(monkeypatch, handler)
    assert len(findings) == len(AUTH_PROBE_PATHS)
    assert all(f["severity"] == "high" for f in findings)
    # Every path was actually tried AUTH_PROBE_COUNT times
    assert seen.count("https://example.com/api/login") == AUTH_PROBE_COUNT


def test_a_429_anywhere_in_the_burst_clears_the_endpoint(monkeypatch):
    count = {"n": 0}

    def handler(request):
        count["n"] += 1
        return httpx.Response(429 if count["n"] % 3 == 0 else 400)

    assert run(monkeypatch, handler) == []


def test_a_missing_route_is_not_reported_as_unprotected(monkeypatch):
    assert run(monkeypatch, lambda request: httpx.Response(404)) == []


def test_a_connection_failure_is_not_reported_as_unprotected(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    assert run(monkeypatch, handler) == []


def test_findings_are_observed_not_merely_suspected(monkeypatch):
    [finding, *_] = run(monkeypatch, lambda request: httpx.Response(400))
    assert verification.level(finding["id"]) == verification.OBSERVED


def test_generic_rate_limit_findings_are_also_observed():
    assert verification.level("no_rate_limit_api_chat") == verification.OBSERVED
