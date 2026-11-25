import asyncio
import re
from typing import List, Dict, Any
from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeout
from utils.logger import get_logger
from utils.net_guard import is_public_url_async

logger = get_logger(__name__)


async def fetch_bundles(url: str) -> Dict[str, Any]:
    """
    Launch headless Chromium, navigate to URL,
    intercept all network requests, download all JS bundle files.
    Returns dict with raw JS content and list of bundle URLs found.
    """
    result = {
        "js_content": "",
        "bundle_urls": [],
        "network_requests": [],
        "response_headers": {},
        "final_url": url,
        "error": None
    }

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=[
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

            # Block page-initiated requests to private or internal addresses
            async def guard_route(route):
                if await is_public_url_async(route.request.url):
                    await route.continue_()
                else:
                    await route.abort()

            await context.route("**/*", guard_route)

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

            # Redirects bypass the route guard, so check where we landed
            if not await is_public_url_async(page.url):
                raise ValueError("Target redirected to a non-public address")

            if response:
                result["response_headers"] = dict(response.headers)
                result["final_url"] = page.url

            # Store all intercepted requests
            result["network_requests"] = intercepted_requests

            # Get page HTML to find JS bundle URLs
            html_content = await page.content()

            # Extract JS bundle URLs from HTML
            js_urls = extract_js_urls(html_content, url)
            result["bundle_urls"] = js_urls

            logger.info(f"Found {len(js_urls)} JS bundle files")

            # Download each JS bundle
            all_js_content = []
            for js_url in js_urls[:20]:  # Cap at 20 bundles
                try:
                    js_response = await page.goto(js_url, timeout=10000)
                    if js_response and js_response.ok and await is_public_url_async(js_response.url):
                        content = await js_response.text()
                        # Skip tiny files under 1KB — likely not interesting
                        if len(content) > 1000:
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


def extract_js_urls(html: str, base_url: str) -> List[str]:
    """Extract all JS file URLs from HTML source."""
    urls = []

    # Match <script src="..."> tags
    script_pattern = re.compile(
        r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']',
        re.IGNORECASE
    )

    matches = script_pattern.findall(html)

    for match in matches:
        if match.startswith("http"):
            urls.append(match)
        elif match.startswith("//"):
            urls.append("https:" + match)
        elif match.startswith("/"):
            # Relative URL — prepend base domain
            from urllib.parse import urlparse
            parsed = urlparse(base_url)
            urls.append(f"{parsed.scheme}://{parsed.netloc}{match}")
        else:
            urls.append(f"{base_url.rstrip('/')}/{match}")

    # Also match Next.js chunk patterns in HTML
    chunk_pattern = re.compile(r'"([^"]+/_next/static/chunks/[^"]+\.js)"')
    chunk_matches = chunk_pattern.findall(html)
    for match in chunk_matches:
        if match.startswith("http"):
            urls.append(match)

    # Deduplicate while preserving order
    seen = set()
    unique_urls = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique_urls.append(url)

    return unique_urls