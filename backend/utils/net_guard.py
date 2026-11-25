"""
SSRF protection: the scanner fetches user-supplied URLs (and URLs found inside
the scanned site's JavaScript), so every outbound request must be checked.

Limit: the name is resolved here and again by the HTTP client, so a hostile DNS
server could change the answer in between. Block private ranges at the network
level as well if the scanner runs next to sensitive services.
"""
import asyncio
import ipaddress
import os
import socket
from urllib.parse import urlsplit

import httpx


class BlockedTargetError(httpx.RequestError):
    """Raised for a request to a non-public address."""


def _private_allowed() -> bool:
    # For local testing against backend/mock_vulnerable_target.py only.
    return os.getenv("ALLOW_PRIVATE_SCAN_TARGETS") == "1"


def is_public_url(url: str) -> bool:
    """True only for http(s) URLs whose every resolved address is public."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not host:
        return False
    if _private_allowed():
        return True
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    addresses = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    return bool(addresses) and all(a.is_global and not a.is_multicast for a in addresses)


async def is_public_url_async(url: str) -> bool:
    return await asyncio.to_thread(is_public_url, url)


async def _check_request(request: httpx.Request) -> None:
    if not await is_public_url_async(str(request.url)):
        raise BlockedTargetError(f"Blocked non-public target: {request.url.host}", request=request)


class GuardedAsyncClient(httpx.AsyncClient):
    """httpx client that checks every request, including each redirect hop."""

    def __init__(self, *args, **kwargs):
        hooks = dict(kwargs.pop("event_hooks", None) or {})
        hooks["request"] = [_check_request, *hooks.get("request", [])]
        super().__init__(*args, event_hooks=hooks, **kwargs)
