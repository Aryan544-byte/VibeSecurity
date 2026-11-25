"""
A small forward proxy for the headless browser.

Chromium resolves names itself and follows redirects on its own, so checking
URLs from outside cannot be reliable. Sending all browser traffic through this
proxy puts the address check where the connection is actually made.
"""
import asyncio
from urllib.parse import urlsplit

from utils import net_guard

BLOCKED_HEADER = "x-blocked-by-guard"
_BLOCKED = (
    b"HTTP/1.1 403 Forbidden\r\n"
    b"X-Blocked-By-Guard: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)
_BAD_GATEWAY = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


class GuardedProxy:
    """async with GuardedProxy() as proxy: launch the browser with proxy.url"""

    def __init__(self):
        self.url = ""
        self._server = None
        self._tasks: set = set()

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.url = f"http://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"
        return self

    async def __aexit__(self, *exc):
        self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _handle(self, reader, writer):
        task = asyncio.current_task()
        self._tasks.add(task)
        upstream = None
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)
            request_line, *header_lines = head.decode("latin-1").split("\r\n")
            method, target, version = request_line.split(" ", 2)

            if method == "CONNECT":
                parts = urlsplit(f"//{target}")
                host, port = parts.hostname, parts.port or 443
            else:
                parts = urlsplit(target)
                if parts.scheme != "http":
                    raise ValueError("unsupported request")
                host, port = parts.hostname, parts.port or 80

            address = await asyncio.to_thread(net_guard.resolve_public, host or "", port)
            if address is None:
                writer.write(_BLOCKED)
                await writer.drain()
                return

            try:
                upstream_reader, upstream = await asyncio.wait_for(
                    asyncio.open_connection(address, port), timeout=15)
            except (OSError, asyncio.TimeoutError):
                writer.write(_BAD_GATEWAY)
                await writer.drain()
                return

            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
            else:
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                kept = [
                    h for h in header_lines
                    if h and not h.lower().startswith(("proxy-", "connection:"))
                ]
                # One request per connection: the next one is checked again
                request = "\r\n".join([f"{method} {path} {version}", *kept, "Connection: close", "", ""])
                upstream.write(request.encode("latin-1"))
                await upstream.drain()

            await asyncio.gather(_pipe(reader, upstream), _pipe(upstream_reader, writer))
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
                asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            if upstream:
                upstream.close()
            writer.close()
            self._tasks.discard(task)
