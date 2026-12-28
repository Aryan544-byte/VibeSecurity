"""Scan a public GitHub repository with the same rules as the code scanner and CLI."""
import asyncio
import os
import re
import time
import uuid
from typing import Any, Dict, List
from urllib.parse import quote

from scanner.code_analyzer import analyze_api_route
from scanner.dependencies import check_packages, choose_manifests, parse_manifest
from scanner.env_analyzer import analyze_env_names
from scanner.firebase_analyzer import analyze_firebase_rules
from scanner.opengrep import analyze_files, superseded
from scanner import code_model
from scanner.ai_analyzer import verify_suspected_findings
from scanner.rls_analyzer import analyze_rls_policies
from scanner.schema_analyzer import analyze_schema
from scanner.secret_scanner import scan_for_secrets
from utils.net_guard import GuardedAsyncClient

REPO_PATTERN = re.compile(
    r"^(?:https?://(?:www\.)?github\.com/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)
EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".py", ".mjs", ".cjs")
CONFIG_EXTENSIONS = (".sql", ".rules")
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "venv", ".venv", "vendor", "coverage"}
MAX_FILES = 60
MAX_CONFIG_FILES = 10
MAX_FILE_BYTES = 200_000
MAX_MANIFESTS = 10
MAX_MANIFEST_BYTES = 5_000_000
WEIGHTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}


def _file_priority(path: str) -> tuple:
    """Prefer API routes, auth, middleware, backend and server files when truncating at MAX_FILES."""
    lower = path.lower()
    risky_dirs = ("/api/", "api/", "/routes", "routes/", "/server", "server/", "/auth", "auth/", "middleware", "/db", "supabase", "backend")
    has_risky = any(token in lower for token in risky_dirs)
    is_ui_noise = any(token in lower for token in ("/components/ui/", "/test/", "/tests/", "__tests__", ".test.", ".spec."))
    return (0 if has_risky else (2 if is_ui_noise else 1), path.count("/"), path)


class RepoScanError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def parse_repo(value: str):
    match = REPO_PATTERN.match(value.strip())
    if not match or match.group(2) in (".", ".."):
        raise RepoScanError("Enter a GitHub repository as owner/name or a github.com URL")
    return match.group(1), match.group(2)


def _finding(raw: Dict[str, Any], path: str) -> Dict[str, Any]:
    fix = raw.get("fix")
    return {
        "id": f"{raw.get('id') or raw.get('pattern_id')}:{path}",
        "title": f"{raw.get('name', 'Finding')} ({path})",
        "severity": raw.get("severity", "info"),
        "category": raw.get("category", "General"),
        "technical_detail": raw.get("technical", ""),
        "business_impact": raw.get("business", ""),
        "location": path,
        "evidence": raw.get("evidence"),
        "fix_available": bool(fix),
        "fix_code": fix,
    }


def analyze_file(path: str, content: str) -> List[Dict[str, Any]]:
    raw = [f for f in analyze_api_route(content) if f.get("id") != "api_looks_ok"]
    raw += scan_for_secrets(content, path)
    return [_finding(f, path) for f in raw]


def analyze_config_file(path: str, content: str) -> List[Dict[str, Any]]:
    """Run SQL schema/RLS, Firebase rules, env, and secret checks on non-JS/PY repo config files."""
    lower = path.lower()
    raw: List[Dict[str, Any]] = []
    if lower.endswith(".sql"):
        raw.extend(f for f in analyze_schema(content) if f.get("id") != "schema_looks_ok")
        if "create policy" in content.lower():
            raw.extend(f for f in analyze_rls_policies(content) if f.get("id") != "rls_looks_ok")
    elif lower.endswith(".rules"):
        raw.extend(f for f in analyze_firebase_rules(content) if f.get("id") != "firebase_looks_ok")
    elif ".env" in lower.rsplit("/", 1)[-1]:
        raw.extend(f for f in analyze_env_names(content) if f.get("id") != "env_looks_ok")
    raw.extend(scan_for_secrets(content, path))
    return [_finding(f, path) for f in raw]


async def scan_repo(value: str, review=None) -> Dict[str, Any]:
    owner, name = parse_repo(value)
    started = time.monotonic()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "VibeSecurity"}
    token = os.getenv("GITHUB_TOKEN")

    async with GuardedAsyncClient(timeout=15.0) as client:
        api_headers = {**headers, **({"Authorization": f"Bearer {token}"} if token else {})}
        res = await client.get(
            f"https://api.github.com/repos/{owner}/{name}/git/trees/HEAD?recursive=1", headers=api_headers
        )
        if res.status_code in (404, 409):
            raise RepoScanError("Repository not found, empty or private", 404)
        if res.status_code in (403, 429):
            raise RepoScanError("GitHub rate limit reached, try again later", 503)
        if res.status_code != 200:
            raise RepoScanError("GitHub could not be reached", 502)

        tree = res.json()
        blobs = [e for e in tree.get("tree", []) if e.get("type") == "blob"]
        code = sorted(
            [
                e["path"] for e in blobs
                if e["path"].endswith(EXTENSIONS)
                and not SKIP_DIRS.intersection(e["path"].split("/")[:-1])
                and e.get("size", 0) <= MAX_FILE_BYTES
            ],
            key=_file_priority,
        )
        config_files = [
            e["path"] for e in blobs
            if (
                e["path"].endswith(CONFIG_EXTENSIONS)
                or e["path"].rsplit("/", 1)[-1].startswith(".env")
            )
            and not e["path"].endswith((".env.example", ".env.template"))
            and not SKIP_DIRS.intersection(e["path"].split("/")[:-1])
            and e.get("size", 0) <= MAX_FILE_BYTES
        ]
        workflows = [
            e["path"] for e in blobs
            if e["path"].startswith(".github/workflows/") and e["path"].endswith((".yml", ".yaml"))
        ]
        manifests = choose_manifests([
            e["path"] for e in blobs
            if not SKIP_DIRS.intersection(e["path"].split("/")[:-1])
            and e.get("size", 0) <= MAX_MANIFEST_BYTES
        ])
        semaphore = asyncio.Semaphore(8)

        async def fetch(path: str):
            async with semaphore:
                url = f"https://raw.githubusercontent.com/{owner}/{name}/HEAD/{quote(path)}"
                r = await client.get(url, headers={"User-Agent": "VibeSecurity"})
                return path, r.text if r.status_code == 200 else None

        files = await asyncio.gather(*(fetch(p) for p in code[:MAX_FILES]))
        extra_config_files = await asyncio.gather(*(fetch(p) for p in config_files[:MAX_CONFIG_FILES]))
        workflow_files = await asyncio.gather(*(fetch(p) for p in workflows[:20]))
        manifest_files = await asyncio.gather(*(fetch(p) for p in manifests[:MAX_MANIFESTS]))

        packages, unresolved, unreadable = set(), 0, max(len(manifests) - MAX_MANIFESTS, 0)
        for path, content in manifest_files:
            try:
                found, loose = parse_manifest(path, content)
            except (ValueError, TypeError, AttributeError):  # missing or malformed
                unreadable += 1
                continue
            packages |= found
            unresolved += loose
        dependencies = await check_packages(client, list(packages))

    findings: List[Dict[str, Any]] = []
    scanned = 0
    for path, content in files:
        if content is not None:
            scanned += 1
            findings.extend(analyze_file(path, content))
    for path, content in extra_config_files:
        if content is not None:
            scanned += 1
            findings.extend(analyze_config_file(path, content))
    # Parser-based analysis of the same files, in a thread as it is a subprocess
    deep = await asyncio.to_thread(analyze_files, {p: c for p, c in files if c is not None})
    analysed = deep.get("analysed", set())
    findings = [f for f in findings if not (f["location"] in analysed and superseded(f))]
    findings.extend(_finding({**f, "id": f["id"].split(":", 1)[0]}, f["file"]) for f in deep["findings"])
    findings.extend(dependencies["findings"])
    sources = {path: content for path, content in files if content is not None}
    model = await asyncio.to_thread(code_model.review, sources)
    findings.extend(_finding(f, f["file"]) | {"title": f["name"], "id": f["id"]} for f in model["findings"])
    ai = None
    if review:
        ai = await review(sources, model["flagged"])
        findings.extend(_finding({**f, "id": "ai_suspected"}, f["file"]) | {"title": f["name"], "id": f["id"]}
                        for f in ai["findings"])
    # Second-pass LLM false-positive filter on unconfirmed code findings when Groq/Ollama is active
    findings, fp_meta = await verify_suspected_findings(
        findings,
        code_sources=sources,
        target_url=f"https://github.com/{owner}/{name}",
    )
    # actively exploited flaws first, then by severity
    findings.sort(key=lambda f: (not f.get("actively_exploited"), -WEIGHTS.get(f["severity"], 0)))

    # experimental model hints never change the score
    score = min(sum(WEIGHTS.get(f["severity"], 0) for f in findings
                    if not f["id"].startswith("model_hint")), 100)
    level = ("critical" if score >= 75 else "high" if score >= 50 else
             "medium" if score >= 25 else "low" if score else "clean")
    count = lambda severity: sum(1 for f in findings if f["severity"] == severity)

    return {
        "scan_id": str(uuid.uuid4()),
        "url": f"https://github.com/{owner}/{name}",
        "status": "complete",
        "risk_score": score,
        "risk_level": level,
        "findings": findings,
        "total_critical": count("critical"),
        "total_high": count("high"),
        "total_medium": count("medium"),
        "total_low": count("low"),
        "scan_duration_seconds": round(time.monotonic() - started, 2),
        "tree_sha": tree.get("sha"),
        "files_scanned": scanned,
        # Say so when the report does not cover the whole repository
        "files_skipped": max(len(code) - scanned, 0),
        "truncated": bool(tree.get("truncated")) or len(code) > MAX_FILES,
        # "none": no readable versions; "partial" or "failed": do not read silence as safe
        "dependency_check": (
            "failed" if dependencies["status"] == "failed"
            else "partial" if unresolved or unreadable or dependencies["skipped"]
            else "ok" if dependencies["checked"] else "none"
        ),
        "dependencies_checked": dependencies["checked"],
        "dependencies_unchecked": unresolved + dependencies["skipped"],
        "manifests_unreadable": unreadable,
        "exploited_list_available": dependencies["exploited_list_available"],
        "deep_analysis": deep["status"],
        "ai_review": ai["status"] if ai else None,
        "code_model": model["status"],
        "ai_fp_filtered": fp_meta.get("suppressed", 0) + fp_meta.get("downgraded", 0),
        "ci_configured": any(c and "vibesecurity" in c.lower() for _, c in workflow_files),
    }
