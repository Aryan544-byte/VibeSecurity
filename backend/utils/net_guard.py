"""
SSRF protection: the scanner fetches user-supplied URLs (and URLs found inside
the scanned site's JavaScript), so every outbound request must be checked.

A name is resolved once, every address is checked, and the connection goes to
the checked address. A DNS server that changes its answer afterwards
(DNS rebinding) therefore has no effect.
"""
import asyncio
import ipaddress
import os
import socket
from typing import Optional
from urllib.parse import urlsplit

import httpx


class BlockedTargetError(httpx.RequestError):
    """Raised for a request to a non-public address."""


def _private_allowed() -> bool:
    # For local testing against backend/mock_vulnerable_target.py only.
    return os.getenv("ALLOW_PRIVATE_SCAN_TARGETS") == "1"


def resolve_public(host: str, port: int) -> Optional[str]:
    """Return an address to connect to, or None if the host is not allowed."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return None
    addresses = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    if not addresses:
        return None
    if not _private_allowed() and not all(a.is_global and not a.is_multicast for a in addresses):
        return None
    # IPv4 first: many hosts have no IPv6 route
    return str(sorted(addresses, key=lambda a: a.version)[0])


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
    return resolve_public(host, port) is not None


async def is_public_url_async(url: str) -> bool:
    return await asyncio.to_thread(is_public_url, url)


class PinnedTransport(httpx.AsyncBaseTransport):
    """Connects to the address that was checked, keeping Host and TLS name."""

    def __init__(self, verify: bool = True):
        self._verify = verify
        # One pool per host name, so a TLS connection is never shared between names
        self._pools: dict = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        address = await asyncio.to_thread(resolve_public, host, port)
        if address is None:
            raise BlockedTargetError(f"Blocked non-public target: {host}", request=request)
        pinned = httpx.Request(
            request.method,
            request.url.copy_with(host=address),
            headers=request.headers,  # already carries the original Host header
            stream=request.stream,
            extensions={**request.extensions, "sni_hostname": host},
        )
        pool = self._pools.get(host)
        if pool is None:
            pool = self._pools[host] = httpx.AsyncHTTPTransport(verify=self._verify)
        return await pool.handle_async_request(pinned)

    async def aclose(self) -> None:
        for pool in self._pools.values():
            await pool.aclose()


async def _check_request(request: httpx.Request) -> None:
    if not await is_public_url_async(str(request.url)):
        raise BlockedTargetError(f"Blocked non-public target: {request.url.host}", request=request)


class GuardedAsyncClient(httpx.AsyncClient):
    """httpx client that checks every request, including each redirect hop."""

    def __init__(self, *args, **kwargs):
        if "transport" not in kwargs:
            kwargs["transport"] = PinnedTransport(verify=kwargs.pop("verify", True))
        hooks = dict(kwargs.pop("event_hooks", None) or {})
        hooks["request"] = [_check_request, *hooks.get("request", [])]
        super().__init__(*args, event_hooks=hooks, **kwargs)
