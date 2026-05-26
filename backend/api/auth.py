import os
import httpx
from fastapi import Request
from utils.logger import get_logger

logger = get_logger(__name__)

async def get_user_plan(request: Request):
    """
    Dependency that extracts the Bearer token, fetches the user profile from Supabase,
    and sets request.state.user_plan. If no valid token, defaults to 'free'.
    """
    request.state.user_plan = "free"  # Default
    
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return

    supabase_url = os.getenv("SUPABASE_URL")
    supabase_anon = os.getenv("SUPABASE_ANON_KEY")
    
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
