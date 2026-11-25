import asyncio

import httpx
import pytest

from scanner.url_scanner import run_url_scan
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
