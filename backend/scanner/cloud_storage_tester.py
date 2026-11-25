import asyncio
import httpx
from utils.net_guard import GuardedAsyncClient
import re
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

async def audit_cloud_storage(js_content: str) -> List[Dict[str, Any]]:
    findings = []
    
    # Extract Firebase project IDs
    firebase_projects = set(re.findall(r'projectId["\']?\s*:\s*["\']([a-zA-Z0-9\-]+)["\']', js_content))
    firebase_buckets = set(re.findall(r'storageBucket["\']?\s*:\s*["\']([a-zA-Z0-9\-\.]+)["\']', js_content))
    
    # Extract Supabase info
    supabase_urls = set(re.findall(r'https://[a-zA-Z0-9\-]+\.supabase\.co', js_content))
    supabase_anon_keys = set(re.findall(r'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+', js_content))
    
    async with GuardedAsyncClient(timeout=5.0, verify=False) as client:
        tasks = []
        
        # Test Firebase
        for bucket in firebase_buckets:
            tasks.append(test_firebase_bucket(client, bucket))
        for proj in firebase_projects:
            tasks.append(test_firebase_bucket(client, f"{proj}.appspot.com"))
            
        # Test Supabase
        for url in supabase_urls:
            keys_to_test = list(supabase_anon_keys)[:1] if supabase_anon_keys else [None]
            for key in keys_to_test:
                tasks.append(test_supabase_storage(client, url, key))
                
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, dict) and r:
                    findings.append(r)
                    
    return findings

async def test_firebase_bucket(client: httpx.AsyncClient, bucket: str) -> Dict[str, Any]:
    url = f"https://firebasestorage.googleapis.com/v0/b/{bucket}/o"
    try:
        res = await client.get(url)
        if res.status_code == 200:
            return {
                "id": "firebase_open_storage",
                "title": "Open Firebase Storage Bucket",
                "severity": "high",
                "category": "Insecure Cloud Storage",
                "technical_detail": f"Unauthenticated LIST access granted for Firebase bucket '{bucket}'.",
                "business_impact": "Attackers can list and download all files in your Firebase Storage, potentially exposing user uploads, private documents, or sensitive images.",
                "location": url,
                "evidence": "HTTP 200 OK received on bucket list endpoint.",
                "fix_available": False,
                "fix_code": None
            }
    except Exception:
        pass
    return None

async def test_supabase_storage(client: httpx.AsyncClient, base_url: str, anon_key: str = None) -> Dict[str, Any]:
    url = f"{base_url}/storage/v1/bucket"
    headers = {}
    if anon_key:
        headers["Authorization"] = f"Bearer {anon_key}"
        headers["apikey"] = anon_key
        
    try:
        res = await client.get(url, headers=headers)
        if res.status_code == 200:
            buckets = res.json()
            if isinstance(buckets, list) and len(buckets) > 0:
                public_buckets = [b.get("name") for b in buckets if b.get("public")]
                if public_buckets:
                    return {
                        "id": "supabase_open_storage",
                        "title": "Public Supabase Storage Buckets",
                        "severity": "medium",
                        "category": "Insecure Cloud Storage",
                        "technical_detail": f"Unauthenticated or anon-key access allowed listing buckets: {', '.join(public_buckets)}",
                        "business_impact": "Public buckets allow anyone to read files if they know or guess the file paths. Ensure this is intentional.",
                        "location": url,
                        "evidence": f"Found public buckets: {', '.join(public_buckets)}",
                        "fix_available": False,
                        "fix_code": None
                    }
    except Exception:
        pass
    return None
