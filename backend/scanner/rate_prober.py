import asyncio
import httpx
from utils.net_guard import GuardedAsyncClient
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

PROBE_COUNT = 20
PROBE_TIMEOUT = 5.0
CONCURRENT_REQUESTS = 5

# A generic per-route check (above) only sends GET, so it never reaches these
# POST-only endpoints, which are the most common brute-force target.
AUTH_PROBE_PATHS = ["/api/auth/signin", "/api/login", "/auth/login", "/api/auth/forgot-password"]
AUTH_PROBE_COUNT = 8
AUTH_PROBE_EMAIL = "definitely-not-real-vibesecurity-test@example.com"


async def probe_rate_limits(
    endpoints: List[str],
    base_url: str
) -> List[Dict[str, Any]]:
    """
    Fire rapid requests at discovered endpoints.
    If all requests return 200, there is no rate limiting.
    """
    findings = []

    # Build full URLs for relative endpoints
    full_urls = []
    from urllib.parse import urlparse
    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    for endpoint in endpoints[:8]:  # Test max 8 endpoints
        if endpoint.startswith("http"):
            full_urls.append(endpoint)
        elif endpoint.startswith("/"):
            full_urls.append(base + endpoint)

    if not full_urls:
        logger.info("No endpoints to probe for rate limiting")
        return findings

    for url in full_urls:
        result = await _probe_single_endpoint(url)
        if result["is_unprotected"]:
            findings.append({
                "id": f"no_rate_limit_{url[-20:].replace('/', '_')}",
                "name": f"Financial DoS (FDoS) Risk: No Rate Limiting on {_short_url(url)}",
                "severity": "high",
                "category": "Financial Denial of Service",
                "technical": (
                    f"Endpoint {url} returned {result['success_count']}/{PROBE_COUNT} "
                    f"successful responses with no throttling. "
                    f"No 429 Too Many Requests detected."
                ),
                "business": (
                    f"Anyone can call {_short_url(url)} unlimited times per second with no restriction. "
                    "If this endpoint calls an AI service or payment processor, "
                    "a single attacker running a script overnight can generate a massive bill. "
                    "Real cases have reached $50,000 in a single night."
                ),
                "evidence": (
                    f"{result['success_count']}/{PROBE_COUNT} requests returned 200 OK. "
                    f"Avg response time: {result['avg_ms']}ms"
                ),
                "fix": (
                    "import { Ratelimit } from '@upstash/ratelimit';\n"
                    "import { Redis } from '@upstash/redis';\n"
                    "const ratelimit = new Ratelimit({\n"
                    "  redis: Redis.fromEnv(),\n"
                    "  limiter: Ratelimit.slidingWindow(10, '1 m'),\n"
                    "});\n"
                    "const { success } = await ratelimit.limit(userId);\n"
                    "if (!success) return Response.json({ error: 'Too many requests' }, { status: 429 });"
                ),
            })
        elif result["has_rate_limit"]:
            logger.info(f"Rate limiting confirmed on {url} — 429 detected")

    return findings


async def _probe_single_endpoint(url: str) -> Dict[str, Any]:
    """Send PROBE_COUNT rapid requests and analyze responses."""
    status_codes = []
    response_times = []

    async with GuardedAsyncClient(
        timeout=PROBE_TIMEOUT,
        follow_redirects=True,
        verify=False  # Don't fail on self-signed certs
    ) as client:
        # Fire requests in small concurrent batches
        semaphore = asyncio.Semaphore(CONCURRENT_REQUESTS)

        async def single_request():
            async with semaphore:
                try:
                    import time
                    start = time.monotonic()
                    resp = await client.get(url)
                    elapsed = int((time.monotonic() - start) * 1000)
                    return resp.status_code, elapsed
                except Exception:
                    return None, None

        tasks = [single_request() for _ in range(PROBE_COUNT)]
        results = await asyncio.gather(*tasks)

        for status, elapsed in results:
            if status is not None:
                status_codes.append(status)
            if elapsed is not None:
                response_times.append(elapsed)

    success_count = sum(1 for s in status_codes if s == 200)
    has_429 = any(s == 429 for s in status_codes)
    avg_ms = int(sum(response_times) / len(response_times)) if response_times else 0

    return {
        "success_count": success_count,
        "has_rate_limit": has_429,
        "is_unprotected": success_count >= 18 and not has_429,
        "status_codes": status_codes,
        "avg_ms": avg_ms,
    }


async def probe_auth_rate_limit(base_url: str) -> List[Dict[str, Any]]:
    """
    Login and password-reset endpoints are the most common brute-force and
    credential-stuffing target, and the generic per-route check above never
    reaches them because it only sends GET. Fire a small burst of POST
    requests with a clearly fake test account and look for throttling (429).
    """
    findings = []
    base = base_url.rstrip("/")
    async with GuardedAsyncClient(timeout=PROBE_TIMEOUT, follow_redirects=False, verify=False) as client:
        for path in AUTH_PROBE_PATHS:
            url = base + path
            body = {"email": AUTH_PROBE_EMAIL, "password": "WrongPass123!"}
            statuses = []
            for _ in range(AUTH_PROBE_COUNT):
                try:
                    res = await client.post(url, json=body, headers={"Content-Type": "application/json"})
                except Exception:
                    statuses = []
                    break
                statuses.append(res.status_code)
                if res.status_code == 404:
                    break
            # A route that never answers with a believable auth status is probably not this endpoint
            if not statuses or not any(s in (200, 400, 401, 403, 422) for s in statuses):
                continue
            if 429 not in statuses:
                findings.append({
                    "id": f"no_rate_limit_auth_{path.strip('/').replace('/', '_')}",
                    "name": f"No Rate Limiting on Authentication Endpoint {path}",
                    "severity": "high",
                    "category": "Brute Force / Credential Stuffing",
                    "technical": (
                        f"Sent {len(statuses)} rapid login/reset requests to {url} with no HTTP 429 "
                        f"response. Status codes seen: {statuses}."
                    ),
                    "business": (
                        "An attacker can try thousands of passwords per minute against real accounts "
                        "(credential stuffing), or repeatedly trigger password-reset emails to flood a "
                        "user's inbox, with nothing to slow them down. Add rate limiting per IP address "
                        "and per account on this endpoint."
                    ),
                    "evidence": f"{len(statuses)} requests sent, status codes: {statuses}",
                    "fix": (
                        "import { Ratelimit } from '@upstash/ratelimit';\n"
                        "import { Redis } from '@upstash/redis';\n"
                        "const authLimiter = new Ratelimit({\n"
                        "  redis: Redis.fromEnv(),\n"
                        "  limiter: Ratelimit.slidingWindow(5, '1 m'),\n"
                        "});\n"
                        "const { success } = await authLimiter.limit(`${ip}:${email}`);\n"
                        "if (!success) return Response.json({ error: 'Too many attempts' }, { status: 429 });"
                    ),
                })
    return findings


def _short_url(url: str) -> str:
    """Return last part of URL for display."""
    from urllib.parse import urlparse
    parsed = urlparse(url)
    return parsed.path or url[:50]