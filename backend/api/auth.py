import hmac
import os

import httpx
from fastapi import HTTPException, Request
from utils.logger import get_logger

logger = get_logger(__name__)


def _supabase_config():
    url = os.getenv("SUPABASE_URL") or os.getenv("VITE_SUPABASE_URL")
    anon = os.getenv("SUPABASE_ANON_KEY") or os.getenv("VITE_SUPABASE_ANON_KEY")
    return url, anon

async def get_user_plan(request: Request):
    """
    Dependency that extracts the Bearer token, fetches the user profile from Supabase,
    and sets request.state.user_plan. If no valid token, defaults to 'free'.
    """
    request.state.user_plan = "free"  # Default
    
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return

    supabase_url, supabase_anon = _supabase_config()
    
    if not supabase_url or not supabase_anon:
        logger.warning("Supabase credentials missing, cannot verify user plan")
        return

    try:
        # We query the profiles table using the user's own JWT token.
        # RLS will ensure they only see their own profile.
        async with httpx.AsyncClient() as client:
            res = await client.get(
                f"{supabase_url}/rest/v1/profiles?select=plan",
                headers={
                    "Authorization": auth_header,
                    "apikey": supabase_anon,
                    "Accept": "application/vnd.pgrst.object+json"
                },
                timeout=3.0
            )
            
            if res.status_code == 200:
                data = res.json()
                if data and "plan" in data:
                    request.state.user_plan = data["plan"]
    except Exception as e:
        logger.error(f"Error fetching user plan: {str(e)}")


async def require_user(request: Request) -> dict:
    """Require a valid Supabase session. Returns {"id", "email"}."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sign in required")

    supabase_url, supabase_anon = _supabase_config()
    if not supabase_url or not supabase_anon:
        raise HTTPException(status_code=503, detail="Authentication is not configured")

    try:
        async with httpx.AsyncClient() as client:
            res = await client.get(
                f"{supabase_url}/auth/v1/user",
                headers={"Authorization": auth_header, "apikey": supabase_anon},
                timeout=5.0,
            )
    except httpx.HTTPError as e:
        logger.error(f"Auth check failed: {e}")
        raise HTTPException(status_code=503, detail="Authentication service unavailable")

    user = res.json() if res.status_code == 200 else {}
    if not user.get("id"):
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return {"id": user["id"], "email": user.get("email")}


def require_admin(request: Request) -> None:
    """Require the server-side admin token. Closed when no token is configured."""
    expected = os.getenv("AI_ADMIN_TOKEN", "")
    given = request.headers.get("X-Admin-Token", "")
    if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Admin access required")
