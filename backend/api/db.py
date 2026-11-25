import os
import httpx
from fastapi import APIRouter, Request, HTTPException, Depends
from api.limiter import rate_limit_db
from utils.logger import get_logger

logger = get_logger(__name__)

router = APIRouter()

# The proxy only serves what the frontend uses. Row access is enforced by RLS.
ALLOWED = {
    "profiles": {"GET"},
    "scan_history": {"GET", "POST", "DELETE"},
}

@router.api_route("/db/{table}", methods=["GET", "POST", "DELETE", "PATCH", "PUT"], dependencies=[Depends(rate_limit_db)])
async def supabase_proxy(table: str, request: Request):
    """
    Secure proxy for Supabase queries.
    Prevents exposing direct DB queries in the frontend bundle.
    """
    if request.method not in ALLOWED.get(table, set()):
        raise HTTPException(status_code=403, detail="Not allowed")

    supabase_url = os.getenv("SUPABASE_URL") or os.getenv("VITE_SUPABASE_URL")
    supabase_anon = os.getenv("SUPABASE_ANON_KEY") or os.getenv("VITE_SUPABASE_ANON_KEY")
    
    if not supabase_url or not supabase_anon:
        logger.error("Supabase credentials not configured in backend")
        raise HTTPException(status_code=500, detail="Supabase credentials not configured in backend.")
        
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
        
    target_url = f"{supabase_url}/rest/v1/{table}"
    
    # Forward query parameters
    params = request.query_params
    
    # Forward headers
    headers = {
        "Authorization": auth_header,
        "apikey": supabase_anon,
        "Content-Type": request.headers.get("Content-Type", "application/json"),
        "Prefer": request.headers.get("Prefer", ""),
        "Accept": request.headers.get("Accept", "application/json")
    }
    
    body = None
    if request.method in ["POST", "PUT", "PATCH"]:
        body = await request.body()
        
    async with httpx.AsyncClient() as client:
        try:
            res = await client.request(
                method=request.method,
                url=target_url,
                headers=headers,
                params=params,
                content=body
            )
        except httpx.RequestError as e:
            logger.error(f"Error communicating with database: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Database connection error")
            
    if res.status_code >= 400:
        logger.error(f"Supabase returned {res.status_code}: {res.text}")
        raise HTTPException(status_code=res.status_code, detail=res.text)
        
    if not res.content:
        return None
        
    try:
        return res.json()
    except Exception:
        return res.text
