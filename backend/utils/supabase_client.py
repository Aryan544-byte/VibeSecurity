import os

from fastapi import HTTPException
from supabase import create_client, Client


def get_supabase() -> Client:
    """
    Server-side client for trusted writes (payment webhook). It needs the
    service role key: normal users have no write access to profiles.
    """
    url = os.getenv("SUPABASE_URL") or os.getenv("VITE_SUPABASE_URL")
    key = os.getenv("SUPABASE_SERVICE_ROLE_KEY")
    if not url or not key:
        raise HTTPException(status_code=503, detail="Database is not configured")
    return create_client(url, key)
