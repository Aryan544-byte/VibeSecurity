import os
from supabase import create_client, Client

SUPABASE_URL = os.getenv("VITE_SUPABASE_URL") or os.getenv("SUPABASE_URL", "http://127.0.0.1:54321")
SUPABASE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY") or os.getenv("VITE_SUPABASE_ANON_KEY", "mock-key")

def get_supabase() -> Client:
    return create_client(SUPABASE_URL, SUPABASE_KEY)
