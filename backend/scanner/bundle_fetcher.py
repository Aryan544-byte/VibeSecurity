import asyncio
import re
from typing import List, Dict, Any
from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeout
from utils.logger import get_logger
from utils.egress_proxy import BLOCKED_HEADER, GuardedProxy

logger = get_logger(__name__)


async def fetch_bundles(url: str) -> Dict[str, Any]:
    """
    Launch headless Chromium, navigate to URL,
    intercept all network requests, download all JS bundle files.
    Returns dict with raw JS content and list of bundle URLs found.
    """
    result = {
        "js_content": "",
        "html_content": "",
        "bundle_urls": [],
        "bundle_contents": [],   # individual downloaded bundle strings
        "bundle_files": {},      # {bundle_url: content}
        "inline_scripts": [],    # inline <script> blocks extracted from HTML
        "network_requests": [],
        "response_headers": {},
        "final_url": url,
        "error": None
    }

    try:
        async with GuardedProxy() as proxy, async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                proxy={"server": proxy.url, "bypass": "<-loopback>"},
                args=[
                    # Keep every connection on the proxy
                    "--disable-quic",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                ]
            )

            context = await browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
                ignore_https_errors=True,
                service_workers="block",
            )

            page = await context.new_page()

            # Intercept all network requests
            intercepted_requests = []

            async def handle_request(request):
                intercepted_requests.append({
                    "url": request.url,
                    "method": request.method,
                    "resource_type": request.resource_type,
                })

            page.on("request", handle_request)

            # Navigate to URL — wait until network is idle
            logger.info(f"Navigating to {url}")
            response = await page.goto(
                url,
                wait_until="networkidle",
                timeout=30000
            )

            if response and response.headers.get(BLOCKED_HEADER):
                raise ValueError("Target resolves or redirects to a non-public address")

            if response:
                result["response_headers"] = dict(response.headers)
                result["final_url"] = page.url

            # Store all intercepted requests
            result["network_requests"] = intercepted_requests

            # Get page HTML to find JS bundle URLs and inline scripts
            html_content = await page.content()
            result["html_content"] = html_content[:500_000]  # for passive, read-only HTML checks

            # Extract inline <script> blocks (non-src scripts with executable JS, skip ld+json)
            inline_scripts = extract_inline_scripts(html_content)
            result["inline_scripts"] = inline_scripts

            # Extract JS bundle URLs from HTML (using final page URL so relative paths resolve right)
            effective_url = result["final_url"] or url
            js_urls = extract_js_urls(html_content, effective_url)
            result["bundle_urls"] = js_urls

            logger.info(f"Found {len(js_urls)} JS bundle files and {len(inline_scripts)} inline scripts")

            # Download each JS bundle
            all_js_content = []
            for idx, inline_js in enumerate(inline_scripts):
                all_js_content.append(f"\n\n/* === Inline Script #{idx + 1} === */\n\n{inline_js}")

            for js_url in js_urls[:20]:  # Cap at 20 bundles
                try:
                    js_response = await page.goto(js_url, timeout=10000)
                    if js_response and js_response.ok:
                        content = await js_response.text()
                        # Skip tiny files under 1KB — likely not interesting
                        if len(content) > 1000:
                            result["bundle_contents"].append(content)
                            result["bundle_files"][js_url] = content
                            all_js_content.append(f"\n\n/* === Bundle: {js_url} === */\n\n{content}")
                            logger.info(f"Downloaded bundle: {js_url} ({len(content)} chars)")
                except Exception as e:
                    logger.warning(f"Could not fetch bundle {js_url}: {e}")
                    continue

            result["js_content"] = "\n".join(all_js_content)
            logger.info(f"Total JS content size: {len(result['js_content'])} chars")

            await browser.close()

    except PlaywrightTimeout:
        result["error"] = "Page load timed out after 30 seconds"
        logger.error(f"Timeout loading {url}")
    except Exception as e:
        result["error"] = str(e)
        logger.error(f"Error fetching bundles from {url}: {e}")

    return result


def extract_inline_scripts(html: str) -> List[str]:
    """Extract non-empty inline <script> blocks (excluding JSON-LD / non-JS types)."""
    scripts = []
    pattern = re.compile(r'<script([^>]*)>([\s\S]*?)</script>', re.IGNORECASE)
    for attrs, body in pattern.findall(html):
        if re.search(r'\bsrc\s*=', attrs, re.IGNORECASE):
            continue
        type_match = re.search(r'\btype\s*=\s*["\']([^"\']+)["\']', attrs, re.IGNORECASE)
        if type_match:
            stype = type_match.group(1).lower()
            if stype not in ("text/javascript", "application/javascript", "module"):
                continue
        text = body.strip()
        if len(text) >= 40:
            scripts.append(text[:100_000])
    return scripts[:15]


def extract_js_urls(html: str, base_url: str) -> List[str]:
    """Extract all JS file URLs from HTML source."""
    from urllib.parse import urljoin
    urls = []

    # Match <script src="..."> tags
    script_pattern = re.compile(
        r'<script[^>]+src=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']',
        re.IGNORECASE
    )
    # Also match <link rel="modulepreload" href="...js"> (Vite / ES module chunks)
    preload_pattern = re.compile(
        r'<link[^>]+rel=["\']modulepreload["\'][^>]+href=["\']([^"\']+\.m?js(?:\?[^"\']*)?)["\']',
        re.IGNORECASE
    )

    matches = script_pattern.findall(html) + preload_pattern.findall(html)

    for match in matches:
        urls.append(urljoin(base_url, match))

    # Also match Next.js chunk patterns in HTML
    chunk_pattern = re.compile(r'"([^"]+/_next/static/chunks/[^"]+\.js)"')
    chunk_matches = chunk_pattern.findall(html)
    for match in chunk_matches:
        urls.append(urljoin(base_url, match))

    # Deduplicate while preserving order
    seen = set()
    unique_urls = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)

    return unique_urls