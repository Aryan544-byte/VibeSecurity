import re
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

# Patterns to extract API endpoints from JS bundle
ENDPOINT_PATTERNS = [
    # fetch("...", ...) or fetch('...')
    r'fetch\s*\(\s*["\'`]([^"\'`\s]{4,200})["\'`]',
    # axios.get/post/put/delete("...")
    r'axios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["\'`]([^"\'`\s]{4,200})["\'`]',
    # axios({ url: "..." })
    r'url\s*:\s*["\'`]([^"\'`\s]{4,200})["\'`]',
    # supabase.from("table_name")
    r'supabase\s*\.\s*from\s*\(\s*["\'`]([^"\'`\s]{1,60})["\'`]',
    # Next.js API routes pattern /api/...
    r'["\'`](/api/[a-zA-Z0-9\-_/]{1,100})["\'`]',
    # GraphQL endpoints
    r'["\'`](https?://[^"\'`\s]{4,200}/graphql)["\'`]',
]

# Supabase table extraction: match either explicit supabase client calls (`supabase.from('t')`)
# or chained PostgREST queries (`.from('t').select(...)`), avoiding JS built-ins like Array.from / Buffer.from.
SUPABASE_TABLE_PATTERN = re.compile(
    r'(?:supabase\w*\s*\.\s*from\s*\(\s*["\'`]([^"\'`\s]{1,60})["\'`]\s*\)'
    r'|\b(?!(?:Array|Buffer|Object|Set|Map|String|Uint8Array|Int32Array|URL)\b)'
    r'[A-Za-z_$][\w$]*\s*\.\s*from\s*\(\s*["\'`]([^"\'`\s]{1,60})["\'`]\s*\)\s*\.\s*'
    r'(?:select|insert|update|upsert|delete)\s*\()',
    re.IGNORECASE,
)


def discover_endpoints(js_content: str) -> Dict[str, Any]:
    """
    Extract all API endpoints and Supabase table names
    from the compiled JS bundle.
    """
    endpoints = []
    supabase_tables = []
    seen_endpoints = set()
    seen_tables = set()

    # Extract API endpoints
    for pattern in ENDPOINT_PATTERNS:
        try:
            matches = re.findall(pattern, js_content)
            for match in matches:
                # Filter out obviously non-endpoint strings
                if _is_valid_endpoint(match) and match not in seen_endpoints:
                    seen_endpoints.add(match)
                    endpoints.append(match)
        except re.error:
            continue

    # Extract Supabase table names (skip educational doc/example strings embedded in bundles)
    for m in SUPABASE_TABLE_PATTERN.finditer(js_content):
        table = m.group(1) or m.group(2)
        if table and table not in seen_tables and _is_valid_table_name(table) and not _in_doc_sample(js_content, m.start()):
            seen_tables.add(table)
            supabase_tables.append(table)

    # Categorize endpoints
    api_routes = [e for e in endpoints if e.startswith("/api/")]
    external_urls = [e for e in endpoints if e.startswith("http")]
    relative_routes = [e for e in endpoints if e.startswith("/") and not e.startswith("/api/")]

    logger.info(
        f"Endpoint discovery: {len(api_routes)} API routes, "
        f"{len(supabase_tables)} Supabase tables, "
        f"{len(external_urls)} external URLs"
    )

    return {
        "all_endpoints": endpoints,
        "api_routes": api_routes,
        "external_urls": external_urls,
        "relative_routes": relative_routes,
        "supabase_tables": supabase_tables,
        "total_count": len(endpoints),
    }


def _is_valid_endpoint(endpoint: str) -> bool:
    """Filter out noise — skip obviously non-endpoint strings."""
    if len(endpoint) < 2 or len(endpoint) > 300:
        return False
    # Skip common false positives
    skip_patterns = [
        ".js", ".css", ".png", ".jpg", ".svg", ".ico",
        ".woff", ".ttf", ".map", "webpack", "chunk",
        "__webpack", "node_modules", ".next/static"
    ]
    for skip in skip_patterns:
        if skip in endpoint:
            return False
    return True


def _in_doc_sample(text: str, pos: int) -> bool:
    """True when the match sits inside an embedded code-example/remediation string in a bundle."""
    ctx = text[max(0, pos - 350):min(len(text), pos + 150)]
    return any(marker in ctx for marker in ("// SAFE:", "// WRONG:", "suggestedFix", "CWE-89", "CWE-312", "req.query.id"))


def _is_valid_table_name(name: str) -> bool:
    """Filter Supabase table names — skip common false positives."""
    if len(name) < 2 or len(name) > 50:
        return False
    # Must be alphanumeric with underscores
    if not re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', name):
        return False
    # Skip common JS keywords that get picked up
    skip = {
        'data', 'error', 'user', 'null', 'true', 'false',
        'id', 'type', 'name', 'value', 'key', 'item',
        'result', 'response', 'request', 'config', 'options'
    }
    return name.lower() not in skip


def generate_endpoint_findings(
    endpoints: Dict[str, Any],
    base_url: str
) -> List[Dict[str, Any]]:
    """Generate findings from discovered endpoints."""
    findings = []

    # Flag direct Supabase table access from frontend
    if endpoints["supabase_tables"]:
        tables = ", ".join(endpoints["supabase_tables"])
        findings.append({
            "id": "direct_supabase_frontend",
            "name": "Direct Supabase Queries in Frontend Code",
            "severity": "high",
            "category": "Architecture Risk",
            "technical": f"supabase.from() calls found in client bundle accessing tables: {tables}",
            "business": "Your database is being queried directly from the user's browser. This only works safely if your Row Level Security policies are perfectly configured. One RLS mistake exposes all user data.",
            "evidence": f"Tables accessed from frontend: {tables}",
        })

    # Flag large number of exposed API routes
    if len(endpoints["api_routes"]) > 0:
        routes_preview = ", ".join(endpoints["api_routes"][:5])
        findings.append({
            "id": "exposed_api_routes",
            "name": f"{len(endpoints['api_routes'])} API Routes Discovered in Bundle",
            "severity": "info",
            "category": "Information Disclosure",
            "technical": f"API route map extracted from JS bundle: {routes_preview}{'...' if len(endpoints['api_routes']) > 5 else ''}",
            "business": "Attackers can see your full API surface from your public JS files. Every route listed here will be probed for missing authentication and rate limiting.",
            "evidence": routes_preview,
        })

    return findings