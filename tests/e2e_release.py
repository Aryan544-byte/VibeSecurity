"""Opt-in loopback test: real Vite build, Chromium, Uvicorn, FastAPI, synthetic data."""
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

from playwright.sync_api import sync_playwright
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "backend")]


class Website(SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/fixture" or self.path == "/fixture.js":
            script = self.path.endswith(".js")
            body = (b"const demo = 'profile';\n" + b" " * 2000 if script else
                    b'<!doctype html><title>Local fixture</title><script src="/fixture.js"></script>')
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript" if script else "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/audit"):
            self.path = "/index.html"
        super().do_GET()


def exercise(browser, origin, api):
    page = browser.new_page(viewport={"width": 1200, "height": 900})
    page.set_default_timeout(15000)
    errors = []
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(
        (origin + "/", api + "/")) else route.abort())
    assert page.request.get(api + "/api/v1/health").json()["status"] == "ok"
    page.goto(origin + "/audit?example=1")
    page.get_by_text("Apply suggested policy").click()
    page.get_by_text("Run verification").click()
    page.get_by_text("4/4 profile checks passed", exact=False).first.wait_for()
    with page.expect_download() as report:
        page.get_by_text("Download sample PDF").click()
    assert report.value.path().read_bytes().startswith(b"%PDF")
    page.goto(origin + "/audit")
    page.get_by_text("Code Paste", exact=True).first.click()
    page.locator("textarea:visible").first.fill("import random\nsession_token = random.getrandbits(128)")
    code_endpoint = api + "/api/v1/scan/code"
    quota_start = monotonic()
    with page.expect_response(code_endpoint, timeout=60000) as before:
        page.locator("textarea:visible").first.press("Enter")
    assert before.value.ok, before.value.status
    first = before.value.json()
    assert any(f["id"] == "py_token_rng" for f in first["findings"])
    page.get_by_text("Recheck corrected code").first.click()
    page.get_by_label("Corrected code").fill("import secrets\nsession_token = secrets.token_urlsafe(32)")
    with page.expect_response(code_endpoint, timeout=60000) as after:
        page.get_by_text("Run and compare").click()
    assert after.value.ok, after.value.status
    second = after.value.json()
    assert not any(f["id"] == "py_token_rng" for f in second["findings"])
    page.get_by_text("Compare scans").first.wait_for()
    assert not second["findings"] and second["risk_score"] == 0, second["findings"]
    print("Recheck:", len(first["findings"]), "->", len(second["findings"]),
          "findings. Deeper analysis:", first.get("deep_analysis"), second.get("deep_analysis"))
    # Keep the real guest quota intact. Time the website request separately.
    sleep(max(0, 62 - (monotonic() - quota_start)))
    page.get_by_text("URL Scan", exact=True).first.click()
    page.locator("textarea:visible").first.fill(origin + "/fixture")
    start = monotonic()
    with page.expect_response(api + "/api/v1/scan/full", timeout=90000) as response:
        page.locator("textarea:visible").first.press("Enter")
    assert response.value.ok, response.value.status
    data = response.value.json()
    elapsed = monotonic() - start
    print("Local /scan/full:", round(elapsed, 2), "s", data.get("scan_mode"), data.get("js_bundles_scanned"), "bundles")
    assert data["scan_mode"] == "passive" and data["status"] == "complete"
    assert elapsed < 90 and data["js_bundles_scanned"] >= 1
    assert not errors, errors


def main():
    with TemporaryDirectory() as dist, socket.socket() as sock, ThreadingHTTPServer(
        ("127.0.0.1", 0), lambda *args: Website(*args, directory=dist)
    ) as web:
        sock.bind(("127.0.0.1", 0))
        origin = "http://127.0.0.1:" + str(web.server_port)
        api = "http://127.0.0.1:" + str(sock.getsockname()[1])
        env = dict(os.environ, VITE_API_URL=api, VITE_SUPABASE_URL="", VITE_SUPABASE_ANON_KEY="")
        subprocess.run([shutil.which("node"), "node_modules/vite/bin/vite.js", "build",
                        "--outDir", dist, "--emptyOutDir", "--logLevel", "warn"], env=env, cwd=ROOT / "frontend", check=True)
        os.environ.update(PYTHON_DOTENV_DISABLED="1", FRONTEND_URL=origin, CODE_MODEL_ENABLED="0",
                          MODEL_SERVICE_URL="", RESEND_API_KEY="", GROQ_API_KEY="", OLLAMA_URL="",
                          SUPABASE_URL="", SUPABASE_ANON_KEY="", SUPABASE_SERVICE_ROLE_KEY="")
        from main import app
        from utils import net_guard
        # Only authorize the temporary fixture in this test process. No general private-network access.
        net_guard.resolve_public = lambda host, port: "127.0.0.1" if (host, port) == web.server_address else None
        server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False))
        worker = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        Thread(target=web.serve_forever, daemon=True).start()
        worker.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                sleep(0.05)
            assert server.started
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                try:
                    exercise(browser, origin, api)
                finally:
                    browser.close()
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            web.shutdown()


if __name__ == "__main__":
    main()
