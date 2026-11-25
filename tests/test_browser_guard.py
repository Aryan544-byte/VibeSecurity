"""Real Chromium: redirects and DNS answers are checked where the connection is made."""
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from scanner.bundle_fetcher import fetch_bundles
from utils import net_guard

hits = []


def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Internal(Quiet):
    def do_GET(self):
        hits.append(self.path)
        self.reply(200, b"internal secret")


@pytest.fixture
def servers(monkeypatch):
    hits.clear()
    internal = serve(Internal)
    internal_url = f"http://127.0.0.1:{internal.server_port}/secret"

    class Public(Quiet):
        def do_GET(self):
            if self.path == "/redirect":
                self.reply(302, headers=[("Location", internal_url)])
            elif self.path == "/app.js":
                self.reply(200, b"fetch('/api/users');" + b" " * 2000)
            else:
                page = f'<script src="/app.js"></script><img src="{internal_url}">'
                self.reply(200, page.encode(), [("Content-Type", "text/html")])

    public = serve(Public)
    # "public.test" stands for an internet host; everything else is refused
    monkeypatch.setattr(net_guard, "resolve_public",
                        lambda host, port: "127.0.0.1" if host == "public.test" else None)
    yield f"http://public.test:{public.server_port}"
    internal.shutdown()
    public.shutdown()


def test_page_loads_but_internal_subresources_do_not(servers):
    result = asyncio.run(fetch_bundles(servers + "/"))
    assert result["error"] is None and "/api/users" in result["js_content"]
    assert hits == []


def test_redirect_to_internal_address_never_reaches_it(servers):
    result = asyncio.run(fetch_bundles(servers + "/redirect"))
    assert result["error"] and "internal secret" not in result["js_content"]
    assert hits == []


def test_http_client_connects_to_the_checked_address(servers):
    async def get():
        async with net_guard.PinnedTransport() as transport:
            async with httpx.AsyncClient(transport=transport) as client:
                return await client.get(servers + "/app.js")

    # public.test does not exist in DNS, so success proves the pinned address is used
    assert asyncio.run(get()).status_code == 200
