import re
import httpx
from utils.net_guard import GuardedAsyncClient
import asyncio
from typing import List, Dict, Any, Optional
from utils.logger import get_logger

logger = get_logger(__name__)


def extract_supabase_credentials(js_content: str) -> Optional[Dict[str, str]]:
    """
    Find Supabase URL and anon key in compiled JS bundle.
    These are designed to be public — they appear in every
    Supabase app's frontend code.
    """
    # Pattern for Supabase project URL
    url_patterns = [
        r'https://([a-zA-Z0-9]{20})\.supabase\.co',
        r'SUPABASE_URL["\s]*[:=]["\s]*(https://[^"\'`\s]+supabase\.co[^"\'`\s]*)',
        r'supabaseUrl["\s]*[:=]["\s]*["\`](https://[^"\'`\s]+)["\`]',
    ]

    # Pattern for anon key — long JWT starting with eyJ
    key_patterns = [
        r'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9\-_]{50,500}\.[a-zA-Z0-9\-_]{40,100}',
        r'SUPABASE_(?:ANON_)?KEY["\s]*[:=]["\s]*["\`](eyJ[a-zA-Z0-9\-_\.]{50,})["\`]',
        r'supabaseKey["\s]*[:=]["\s]*["\`](eyJ[a-zA-Z0-9\-_\.]{50,})["\`]',
    ]

    supabase_url = None
    anon_key = None

    # Find URL
    for pattern in url_patterns:
        match = re.search(pattern, js_content)
        if match:
            if match.group(0).startswith("https://"):
                supabase_url = match.group(0).split('"')[0].split("'")[0].split("`")[0]
            else:
                supabase_url = f"https://{match.group(1)}.supabase.co"
            break

    # Find anon key
    for pattern in key_patterns:
        match = re.search(pattern, js_content)
        if match:
            full_match = match.group(0)
            # Extract just the JWT token
            jwt_match = re.search(r'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9\-_]+\.[a-zA-Z0-9\-_]+', full_match)
            if jwt_match:
                anon_key = jwt_match.group(0)
            break

    if supabase_url and anon_key:
        logger.info(f"Found Supabase credentials in bundle: {supabase_url}")
        return {"url": supabase_url, "anon_key": anon_key}

    return None


async def test_rls_with_anon_key(
    supabase_url: str,
    anon_key: str,
    tables: List[str]
) -> List[Dict[str, Any]]:
    """
    The killer feature — use the public anon key found in the bundle
    to actually query the database as an anonymous user.
    If data comes back, RLS is misconfigured or disabled.
    """
    findings = []

    if not tables:
        # Try common table names if none discovered
        tables = [
            "users", "profiles", "posts", "orders",
            "products", "comments", "messages", "subscriptions"
        ]

    async with GuardedAsyncClient(
        timeout=10.0,
        headers={
            "apikey": anon_key,
            "Authorization": f"Bearer {anon_key}",
            "Content-Type": "application/json",
        }
    ) as client:
        for table in tables[:10]:  # Test max 10 tables
            try:
                # Query the table via Supabase REST API
                # limit=3 — we only need to confirm data exists
                response = await client.get(
                    f"{supabase_url}/rest/v1/{table}",
                    params={"limit": 3, "select": "*"}
                )

                logger.info(f"RLS test on table '{table}': HTTP {response.status_code}")

                if response.status_code == 200:
                    data = response.json()
                    if isinstance(data, list) and len(data) > 0:
                        # Data returned — RLS is off or misconfigured
                        row_count = len(data)
                        sample_keys = list(data[0].keys()) if data else []

                        # Check if sensitive columns are exposed
                        sensitive_cols = [
                            k for k in sample_keys
                            if any(s in k.lower() for s in [
                                "email", "password", "phone", "address",
                                "secret", "token", "key", "ssn", "dob",
                                "credit", "card", "premium", "subscription"
                            ])
                        ]

                        severity = "critical" if sensitive_cols else "high"

                        findings.append({
                            "id": f"rls_disabled_{table}",
                            "name": f"RLS Disabled — Table '{table}' Publicly Readable",
                            "severity": severity,
                            "category": "RLS Misconfiguration",
                            "technical": (
                                f"Anonymous query to {supabase_url}/rest/v1/{table} "
                                f"returned {row_count} rows without authentication. "
                                f"Columns exposed: {', '.join(sample_keys[:8])}. "
                                f"Sensitive columns detected: {', '.join(sensitive_cols) if sensitive_cols else 'none obvious'}."
                            ),
                            "business": (
                                f"Anyone on the internet can read all data in your '{table}' table "
                                f"right now with zero authentication. "
                                + (
                                    f"This includes sensitive fields: {', '.join(sensitive_cols)}. "
                                    "Carries statutory penalties up to EUR 20M / INR 250 Crore under GDPR / DPDP Act."
                                    if sensitive_cols else
                                    "Enable Row Level Security on this table immediately in your Supabase dashboard."
                                )
                            ),
                            "evidence": (
                                f"Confirmed: {row_count} rows returned from anonymous request. "
                                f"Columns visible: {', '.join(sample_keys[:6])}"
                            ),
                            "fix": (
                                f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY;\n'
                                f'CREATE POLICY "User access" ON "{table}"\n'
                                "FOR SELECT USING (auth.uid() = user_id);"
                            ),
                        })

                elif response.status_code == 401:
                    logger.info(f"Table '{table}' properly requires authentication")

                elif response.status_code == 404:
                    logger.info(f"Table '{table}' not found or not exposed")

            except Exception as e:
                logger.warning(f"RLS test failed for table '{table}': {e}")
                continue

    if not findings:
        logger.info("RLS test complete — no open tables found with anon key")

    return findings


async def run_rls_scan(
    js_content: str,
    discovered_tables: List[str]
) -> Dict[str, Any]:
    """
    Full RLS scan pipeline:
    1. Extract Supabase credentials from bundle
    2. Test each table with anon key
    3. Return findings
    """
    result = {
        "supabase_found": False,
        "supabase_url": None,
        "findings": [],
        "tables_tested": [],
    }

    credentials = extract_supabase_credentials(js_content)

    if not credentials:
        logger.info("No Supabase credentials found in bundle — skipping RLS test")
        return result

    result["supabase_found"] = True
    result["supabase_url"] = credentials["url"]

    # Combine discovered tables with common ones
    tables_to_test = list(set(discovered_tables + [
        "users", "profiles", "posts", "orders", "subscriptions"
    ]))
    result["tables_tested"] = tables_to_test

    findings = await test_rls_with_anon_key(
        credentials["url"],
        credentials["anon_key"],
        tables_to_test
    )

    result["findings"] = findings
    return result