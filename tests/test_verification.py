"""The probes that may claim "proven", against fake sites that try to fool them."""
import asyncio

import httpx
import pytest

import scanner.verification as verification
from scanner.active_prober import probe_common_path, probe_cors, probe_graphql, probe_open_redirect
from scanner.url_scanner import _format_finding


def run(probe, handler, *args):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await probe(client, "https://site.test", *args)

    return asyncio.run(go())


def test_an_exposed_file_is_proven_without_copying_it():
    secret = "DB_PASSWORD=very-private-value-123"
    found = run(probe_common_path, lambda r: httpx.Response(200, text=secret), "/.env")
    assert verification.level(found["id"]) == "proven"
    assert "very-private-value" not in str(found) and "db_password" not in found["evidence"]


def test_redirect_must_really_leave_the_site():
    def stays(request):  # keeps the address only as a query value
        return httpx.Response(302, headers={"location": "/login?next=https://evil-vibesecurity-test.com"})

    def leaves(request):
        return httpx.Response(302, headers={"location": "https://evil-vibesecurity-test.com/x"})

    assert run(probe_open_redirect, stays) is None
    assert run(probe_open_redirect, leaves)["id"] == "open_redirect"


def test_graphql_needs_a_real_schema():
    refused = lambda r: httpx.Response(200, json={"errors": [{"message": "__schema is disabled"}]})
    open_ = lambda r: httpx.Response(200, json={"data": {"__schema": {"types": [{"name": "Query"}]}}})
    assert run(probe_graphql, refused) is None
    assert run(probe_graphql, open_)["id"] == "graphql_introspection"


@pytest.mark.parametrize("origin,proof", [("reflect", True), ("*", False)])
def test_cors_is_proven_only_when_the_origin_is_reflected(origin, proof):
    def handler(request):
        allow = request.headers["origin"] if origin == "reflect" else "*"
        return httpx.Response(204, headers={"access-control-allow-origin": allow,
                                            "access-control-allow-credentials": "true"})

    assert run(probe_cors, handler, "/api")["proof"] is proof


def test_levels_and_order():
    findings = [
        {"id": "x", "verification": "suspected", "severity": "critical"},
        {"id": "y", "verification": "proven", "severity": "low"},
        {"id": "z", "verification": "observed", "severity": "high"},
    ]
    assert [f["id"] for f in verification.order(findings)] == ["y", "z", "x"]
    assert verification.level("missing_csp") == "observed"
    assert verification.level("rls_disabled_users") == "observed"
    assert verification.level("ssrf_potential_endpoints") == "suspected"
    assert verification.level("KB-SQLI-001") == "suspected"


def test_secrets_are_removed_from_evidence():
    key = "sk_" + "live_" + "Q1w2E3r4" * 4
    finding = _format_finding("x", "t", "high", "c", "d", "b", evidence=f'key = "{key}"')
    assert key not in finding["evidence"] and finding["verification"] == "suspected"
