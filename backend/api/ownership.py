"""
Proof that a user controls a website. Active tests run only with this proof.

The token is derived from the user and the host, so nothing has to be stored:
the proof is read from the site again before every active scan, and stops
working as soon as the owner removes it.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import time
from html.parser import HTMLParser
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from api.auth import require_user
from api.limiter import rate_limit_ownership
from utils.helpers import clean_url, is_valid_url
from utils.logger import get_logger
from utils.net_guard import GuardedAsyncClient

logger = get_logger(__name__)

router = APIRouter(prefix="/ownership", tags=["ownership"])

FILE_PATH = "/.well-known/vibesecurity.txt"
META_NAME = "vibesecurity-verify"
DNS_LABEL = "_vibesecurity"


def host_of(url: str) -> str:
    """Host (with a non-default port) that a proof applies to."""
    url = clean_url(url)
    if not is_valid_url(url):
        raise HTTPException(status_code=400, detail="Invalid URL")
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    return host if parts.port in (None, 80, 443) else f"{host}:{parts.port}"


def token_for(user_id: str, host: str) -> Optional[str]:
    secret = os.getenv("OWNERSHIP_SECRET", "")
    if len(secret) < 16:
        return None  # not configured: nobody can be verified
    digest = hmac.new(secret.encode(), f"{user_id}\n{host}".encode(), hashlib.sha256).hexdigest()
    return f"vibesecurity-verify={digest[:40]}"


class _MetaFinder(HTMLParser):
    """Collects the verification meta tag, only from the page's <head>."""

    def __init__(self):
        super().__init__()
        self.in_head = False
        self.values = []

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self.in_head = True
        elif tag == "body":
            self.in_head = False
        elif tag == "meta" and self.in_head:
            data = dict(attrs)
            if data.get("name") == META_NAME:
                self.values.append((data.get("content") or "").strip())

    def handle_endtag(self, tag):
        if tag == "head":
            self.in_head = False


def dns_name(host: str) -> Optional[str]:
    """Where the TXT record goes. IP addresses have no DNS records to prove."""
    name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
    try:
        ipaddress.ip_address(name.strip("[]"))
        return None
    except ValueError:
        return f"{DNS_LABEL}.{name}" if "." in name else None


async def _txt_records(name: str) -> list:
    try:
        answer = await dns.asyncresolver.resolve(name, "TXT", lifetime=5.0)
    except dns.exception.DNSException:
        return []
    # A long value is split into several strings that belong together
    return [b"".join(record.strings).decode("utf-8", "replace").strip() for record in answer]


def _client():
    # No redirects: the proof must come from this host itself
    return GuardedAsyncClient(timeout=8.0, follow_redirects=False)


async def find_proof(user_id: str, url: str) -> Optional[str]:
    """Return "dns", "file" or "meta" if the site carries this user's token."""
    host = host_of(url)
    token = token_for(user_id, host)
    if not token:
        return None
    name = dns_name(host)
    if name and token in await _txt_records(name):
        return "dns"
    scheme = urlsplit(clean_url(url)).scheme
    try:
        async with _client() as client:
            res = await client.get(f"{scheme}://{host}{FILE_PATH}")
            if res.status_code == 200 and token in [line.strip() for line in res.text[:2000].splitlines()]:
                return "file"
            res = await client.get(f"{scheme}://{host}/")
            if res.status_code == 200:
                finder = _MetaFinder()
                finder.feed(res.text[:200_000])
                if token.split("=", 1)[1] in finder.values or token in finder.values:
                    return "meta"
    except httpx.HTTPError as e:
        logger.info(f"Ownership check could not reach {host}: {e}")
    return None


def audit_active_scan(user_id: str, url: str, method: str) -> None:
    """Record who ran an active test against what."""
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "user_id": user_id, "url": url, "proof": method}
    logger.info(f"ACTIVE_SCAN {json.dumps(entry)}")
    path = Path(os.getenv("AUDIT_LOG") or Path(__file__).resolve().parent.parent / "data" / "active_tests.jsonl")
    path.parent.mkdir(parents=True, exist_ok=True)
    # If this fails the error propagates, so no active test goes unrecorded
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


class SiteRequest(BaseModel):
    url: str = Field(..., max_length=2000)


@router.post("/challenge", dependencies=[Depends(rate_limit_ownership)])
async def challenge(request: Request, payload: SiteRequest, user: dict = Depends(require_user)):
    host = host_of(payload.url)
    token = token_for(user["id"], host)
    if not token:
        raise HTTPException(status_code=503, detail="Site verification is not configured")
    return {
        "host": host,
        "file_path": FILE_PATH,
        "file_content": token,
        "dns_name": dns_name(host),  # TXT record value = file_content
        "meta_tag": f'<meta name="{META_NAME}" content="{token}">',
    }


@router.post("/check", dependencies=[Depends(rate_limit_ownership)])
async def check(request: Request, payload: SiteRequest, user: dict = Depends(require_user)):
    method = await find_proof(user["id"], payload.url)
    return {"host": host_of(payload.url), "verified": bool(method), "method": method}
