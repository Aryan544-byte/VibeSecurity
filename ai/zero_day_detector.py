"""
VibeSecurity Zero-Day & Novel Vulnerability Detector
====================================================
Discovers novel and zero-day vulnerabilities that do not match fixed
signatures by combining taint/data-flow heuristics, behavioral anomaly
detection, Shannon entropy & obfuscation analysis, supply chain checks,
and attack surface mapping.

Uses only the Python standard library.
"""

from __future__ import annotations

import asyncio
import collections
import datetime
import hashlib
import json
import logging
import math
import os
import re
import statistics
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("vibesecurity.ai.zero_day_detector")

# ---------------------------------------------------------------------------
# Constants & Shared Helpers
# ---------------------------------------------------------------------------

_SEVERITY_ORDER: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_SANITIZER_KEYWORDS: Tuple[str, ...] = (
    "escape",
    "sanitize",
    "DOMPurify",
    "zod",
    "parseInt",
    "encodeURIComponent",
    "parameterized",
    "path.basename",
    "isSafeUrl",
)

_POPULAR_PACKAGES: Tuple[str, ...] = (
    # npm
    "express",
    "react",
    "react-dom",
    "lodash",
    "axios",
    "chalk",
    "commander",
    "debug",
    "dotenv",
    "jsonwebtoken",
    "mongoose",
    "moment",
    "next",
    "nodemon",
    "prettier",
    "eslint",
    "typescript",
    "webpack",
    "vite",
    "tailwindcss",
    "cors",
    "helmet",
    "uuid",
    "zod",
    "bcrypt",
    "bcryptjs",
    "cheerio",
    "puppeteer",
    "playwright",
    "socket.io",
    "redis",
    "pg",
    "mysql2",
    "sequelize",
    "prisma",
    "yargs",
    "inquirer",
    "ora",
    "minimist",
    "glob",
    "rimraf",
    "cross-env",
    "node-fetch",
    "body-parser",
    "cookie-parser",
    "multer",
    "stripe",
    # PyPI
    "requests",
    "flask",
    "django",
    "fastapi",
    "uvicorn",
    "pydantic",
    "sqlalchemy",
    "numpy",
    "pandas",
    "scipy",
    "scikit-learn",
    "torch",
    "tensorflow",
    "pillow",
    "beautifulsoup4",
    "lxml",
    "pyyaml",
    "cryptography",
    "pyjwt",
    "boto3",
    "botocore",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "pytest",
    "black",
    "flake8",
    "mypy",
    "celery",
    "redis",
    "psycopg2",
    "pymongo",
    "httpx",
    "aiohttp",
    "jinja2",
    "click",
    "typer",
    "rich",
    "tqdm",
    "setuptools",
    "wheel",
    "pip",
    "packaging",
)


def _safe_compile(pattern: str, flags: int = 0) -> Optional[re.Pattern[str]]:
    """Compile a regex pattern safely, returning None on error."""
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        logger.warning("Failed to compile regex %r: %s", pattern, exc)
        return None


def _stable_id(prefix: str, *parts: Any) -> str:
    """Generate a deterministic short identifier from key finding attributes."""
    raw = "|".join(str(p) for p in parts)
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def _levenshtein_distance(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein distance between two short strings."""
    if a == b:
        return 0
    len_a, len_b = len(a), len(b)
    if len_a == 0:
        return len_b
    if len_b == 0:
        return len_a

    # Guard against huge inputs
    if len_a > 128 or len_b > 128:
        return abs(len_a - len_b) + 10

    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[len_a][len_b]


# ---------------------------------------------------------------------------
# 1. DataFlowAnalyzer
# ---------------------------------------------------------------------------


class DataFlowAnalyzer:
    """Tracks tainted user-controlled inputs through assignments to dangerous sinks."""

    SOURCES: Tuple[Tuple[str, str], ...] = (
        ("req.body", r"\breq\.body\b"),
        ("req.query", r"\breq\.query\b"),
        ("req.params", r"\breq\.params\b"),
        ("request.json", r"\brequest\.json\b"),
        ("request.form", r"\brequest\.form\b"),
        ("request.args", r"\brequest\.args\b"),
        ("window.location", r"\bwindow\.location\b"),
        ("document.URL", r"\bdocument\.URL\b"),
        ("input(", r"\binput\s*\("),
        ("sys.argv", r"\bsys\.argv\b"),
        ("process.env", r"\bprocess\.env\b"),
    )

    SINKS: Tuple[Tuple[str, str, str, str], ...] = (
        # (name, regex, category, default_severity)
        ("eval", r"\beval\s*\(", "code_injection", "critical"),
        ("exec", r"\bexec\s*\(", "code_injection", "critical"),
        ("execSync", r"\bexecSync\s*\(", "command_injection", "critical"),
        ("spawn", r"\bspawn\s*\(", "command_injection", "high"),
        ("os.system", r"\bos\.system\s*\(", "command_injection", "critical"),
        ("subprocess", r"\bsubprocess\.\w+\s*\(", "command_injection", "high"),
        ("innerHTML", r"\.innerHTML\s*=", "xss", "high"),
        ("outerHTML", r"\.outerHTML\s*=", "xss", "high"),
        ("document.write", r"\bdocument\.write\s*\(", "xss", "high"),
        ("dangerouslySetInnerHTML", r"\bdangerouslySetInnerHTML\b", "xss", "high"),
        ("SQL .query(", r"\.query\s*\(", "sql_injection", "critical"),
        ("SQL .execute(", r"\.execute\s*\(", "sql_injection", "critical"),
        ("fetch(", r"\bfetch\s*\(", "ssrf", "medium"),
        ("axios", r"\baxios(?:\.\w+)?\s*\(", "ssrf", "medium"),
        ("fs.readFile", r"\bfs\.readFile(?:Sync)?\s*\(", "path_traversal", "high"),
        ("open(", r"(?<![.\w])open\s*\(", "path_traversal", "high"),
        ("res.redirect", r"\bres\.redirect\s*\(", "open_redirect", "medium"),
    )

    _ASSIGN_RE = _safe_compile(
        r"^\s*(?:(?:const|let|var)\s+)?(\{[^}]+\}|[A-Za-z_]\w*)\s*=\s*(.+?)\s*;?\s*$"
    )
    _IDENT_RE = _safe_compile(r"\b([A-Za-z_]\w*)\b")

    def __init__(self) -> None:
        """Initialize compiled source, sink, and sanitizer patterns."""
        self._source_patterns: List[Tuple[str, re.Pattern[str]]] = []
        for name, pat in self.SOURCES:
            compiled = _safe_compile(pat)
            if compiled is not None:
                self._source_patterns.append((name, compiled))

        self._sink_patterns: List[Tuple[str, re.Pattern[str], str, str]] = []
        for name, pat, cat, sev in self.SINKS:
            compiled = _safe_compile(pat)
            if compiled is not None:
                self._sink_patterns.append((name, compiled, cat, sev))

        self._sanitizer_patterns: List[Tuple[str, re.Pattern[str]]] = []
        for kw in _SANITIZER_KEYWORDS:
            compiled = _safe_compile(r"\b" + re.escape(kw) + r"\b")
            if compiled is not None:
                self._sanitizer_patterns.append((kw, compiled))

    def _find_sanitizers(self, text: str) -> List[str]:
        """Return sanitizer names referenced in the given code snippet."""
        found: List[str] = []
        for name, pat in self._sanitizer_patterns:
            if pat.search(text):
                found.append(name)
        return found

    def _extract_assigned_vars(self, lhs: str) -> List[str]:
        """Extract variable names from a simple or destructured LHS."""
        lhs = lhs.strip()
        if lhs.startswith("{") and lhs.endswith("}"):
            inner = lhs[1:-1]
            names: List[str] = []
            for part in inner.split(","):
                part = part.strip()
                if not part:
                    continue
                if ":" in part:
                    part = part.split(":", 1)[1].strip()
                if "=" in part:
                    part = part.split("=", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_]\w*", part):
                    names.append(part)
            return names
        if re.fullmatch(r"[A-Za-z_]\w*", lhs):
            return [lhs]
        return []

    def analyze_taint_flow(self, code: str) -> List[Dict[str, Any]]:
        """
        Track user-controlled sources through variable assignments to dangerous sinks.

        Args:
            code: Source code string (JavaScript, TypeScript, or Python).

        Returns:
            List of taint flow dictionaries describing source-to-sink paths.
        """
        if not code or not isinstance(code, str):
            return []

        results: List[Dict[str, Any]] = []
        # var_name -> {"source": str, "chain": list[str], "sanitizers": list[str], "line": int}
        tainted_vars: Dict[str, Dict[str, Any]] = {}
        lines = code.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line or line.startswith(("//", "#", "/*", "*")):
                continue

            line_sanitizers = self._find_sanitizers(line)

            # 1. Check direct source on this line
            direct_sources = [
                src_name for src_name, pat in self._source_patterns if pat.search(line)
            ]

            # 2. Check assignment propagation
            if self._ASSIGN_RE is not None:
                m = self._ASSIGN_RE.match(raw_line)
                if m:
                    lhs_raw, rhs = m.group(1), m.group(2)
                    rhs_sanitizers = self._find_sanitizers(rhs)
                    lhs_vars = self._extract_assigned_vars(lhs_raw)

                    if direct_sources:
                        src = direct_sources[0]
                        for var in lhs_vars:
                            tainted_vars[var] = {
                                "source": src,
                                "chain": [src, var],
                                "sanitizers": list(rhs_sanitizers),
                                "line": line_no,
                            }
                    elif self._IDENT_RE is not None:
                        rhs_idents = self._IDENT_RE.findall(rhs)
                        for ident in rhs_idents:
                            if ident in tainted_vars:
                                parent = tainted_vars[ident]
                                combined_san = list(
                                    dict.fromkeys(parent["sanitizers"] + rhs_sanitizers)
                                )
                                for var in lhs_vars:
                                    tainted_vars[var] = {
                                        "source": parent["source"],
                                        "chain": parent["chain"] + [var],
                                        "sanitizers": combined_san,
                                        "line": line_no,
                                    }
                                break

            # 3. Check sinks on this line
            for sink_name, sink_pat, category, default_sev in self._sink_patterns:
                if not sink_pat.search(line):
                    continue

                # Case A: direct source in sink call on the same line
                if direct_sources:
                    src = direct_sources[0]
                    sanitizers = list(dict.fromkeys(line_sanitizers))
                    is_san = len(sanitizers) > 0
                    results.append(
                        {
                            "source": src,
                            "sink": sink_name,
                            "sink_category": category,
                            "variable": src,
                            "taint_chain": [src, sink_name],
                            "line_number": line_no,
                            "code_snippet": line[:240],
                            "sanitizers_found": sanitizers,
                            "is_sanitized": is_san,
                            "severity": "low" if is_san else default_sev,
                            "confidence": 0.45 if is_san else 0.90,
                        }
                    )
                    continue

                # Case B: tainted variable flows into sink
                if self._IDENT_RE is not None:
                    idents_on_line = self._IDENT_RE.findall(line)
                    matched_var: Optional[str] = None
                    for ident in idents_on_line:
                        if ident in tainted_vars:
                            matched_var = ident
                            break
                    if matched_var is not None:
                        info = tainted_vars[matched_var]
                        sanitizers = list(
                            dict.fromkeys(info["sanitizers"] + line_sanitizers)
                        )
                        is_san = len(sanitizers) > 0
                        hop_count = max(1, len(info["chain"]) - 1)
                        conf = max(0.55, 0.88 - 0.05 * (hop_count - 1))
                        if is_san:
                            conf = min(conf, 0.40)
                        results.append(
                            {
                                "source": info["source"],
                                "sink": sink_name,
                                "sink_category": category,
                                "variable": matched_var,
                                "taint_chain": info["chain"] + [sink_name],
                                "line_number": line_no,
                                "code_snippet": line[:240],
                                "sanitizers_found": sanitizers,
                                "is_sanitized": is_san,
                                "severity": "low" if is_san else default_sev,
                                "confidence": round(conf, 2),
                            }
                        )

        return results

    def find_unsanitized_paths(self, taint_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Flag taint paths that lack known sanitization or validation controls.

        Args:
            taint_results: Output from :meth:`analyze_taint_flow`.

        Returns:
            List of unsanitized taint path dictionaries with remediation hints.
        """
        if not taint_results:
            return []

        recommendations: Dict[str, List[str]] = {
            "xss": ["DOMPurify", "escape", "encodeURIComponent"],
            "sql_injection": ["parameterized", "zod", "parseInt"],
            "command_injection": ["zod", "escape", "parameterized"],
            "code_injection": ["zod", "escape"],
            "path_traversal": ["path.basename", "sanitize", "zod"],
            "ssrf": ["isSafeUrl", "zod", "encodeURIComponent"],
            "open_redirect": ["isSafeUrl", "encodeURIComponent"],
        }

        unsanitized: List[Dict[str, Any]] = []
        for item in taint_results:
            if not isinstance(item, dict):
                continue
            sanitizers = item.get("sanitizers_found") or []
            has_valid_sanitizer = any(
                any(kw.lower() == str(s).lower() for kw in _SANITIZER_KEYWORDS)
                for s in sanitizers
            )
            if not item.get("is_sanitized", False) and not has_valid_sanitizer:
                cat = str(item.get("sink_category", "unknown"))
                enriched = dict(item)
                enriched["unsanitized"] = True
                enriched["risk_reason"] = (
                    f"User-controlled input from '{item.get('source')}' reaches "
                    f"dangerous sink '{item.get('sink')}' without sanitization."
                )
                enriched["recommended_sanitizers"] = recommendations.get(
                    cat, ["sanitize", "escape", "zod"]
                )
                unsanitized.append(enriched)

        return unsanitized


# ---------------------------------------------------------------------------
# 2. BehaviorAnalyzer
# ---------------------------------------------------------------------------


class BehaviorAnalyzer:
    """Detects HTTP response anomalies, timing side-channels, and information leakage."""

    _STACK_TRACE_PATTERNS: Tuple[Tuple[str, str], ...] = (
        ("python_traceback", r"Traceback \(most recent call last\):"),
        ("python_frame", r'File "[^"]+", line \d+, in \w+'),
        ("node_stack", r"\bat\s+[\w.<>]+\s+\((?:[^)]+:\d+:\d+)\)"),
        ("java_stack", r"\bat\s+[a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)"),
        ("dotnet_stack", r"\bat\s+[\w.]+\(.*?\)\s+in\s+.*?:line\s+\d+"),
        ("php_error", r"(?:Fatal error|Warning|Notice):.+?\bin\s+/\S+\s+on line\s+\d+"),
    )

    _SQL_ERROR_PATTERNS: Tuple[str, ...] = (
        r"SQL syntax.*?MySQL",
        r"Warning.*?\Wmysqli?_",
        r"PostgreSQL.*?ERROR",
        r"pg_query\(\):",
        r"ORA-\d{5}",
        r"Microsoft OLE DB Provider for SQL Server",
        r"SQLite\.Exception",
        r"Unclosed quotation mark after the character string",
    )

    _SECRET_PATTERNS: Tuple[Tuple[str, str, str], ...] = (
        ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b", "critical"),
        ("private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "critical"),
        ("jwt_token", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "high"),
        ("generic_api_key", r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "high"),
        ("internal_ip", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", "medium"),
        ("filesystem_path", r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|inetpub)\\[^\s\"'<>]+|/(?:var/www|home|etc|opt|usr/local)/[^\s\"'<>]+)", "low"),
    )

    def __init__(self) -> None:
        """Compile behavioral and leakage detection regexes."""
        self._stack_res = [
            (name, _safe_compile(pat, re.IGNORECASE))
            for name, pat in self._STACK_TRACE_PATTERNS
        ]
        self._sql_res = [_safe_compile(pat, re.IGNORECASE) for pat in self._SQL_ERROR_PATTERNS]
        self._secret_res = [
            (name, _safe_compile(pat), sev) for name, pat, sev in self._SECRET_PATTERNS
        ]

    def analyze_response_anomalies(
        self,
        headers: Dict[str, Any],
        body: str,
        status_code: int = 200,
    ) -> List[Dict[str, Any]]:
        """
        Inspect HTTP response headers, body, and status code for behavioral anomalies.

        Args:
            headers: HTTP response headers dictionary.
            body: HTTP response body text.
            status_code: HTTP status code.

        Returns:
            List of anomaly findings.
        """
        findings: List[Dict[str, Any]] = []
        norm_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        body_str = body if isinstance(body, str) else ""

        # 1. Overly permissive CORS with credentials
        acao = norm_headers.get("access-control-allow-origin", "")
        acac = norm_headers.get("access-control-allow-credentials", "").lower()
        if acao.strip() == "*" and acac == "true":
            findings.append(
                {
                    "type": "cors_wildcard_credentials",
                    "severity": "high",
                    "title": "Wildcard CORS with Allow-Credentials Enabled",
                    "detail": "Access-Control-Allow-Origin is '*' while Allow-Credentials is 'true'.",
                    "evidence": f"ACAO={acao}, ACAC={acac}",
                    "confidence": 0.92,
                }
            )

        # 2. Insecure Set-Cookie flags
        set_cookie = norm_headers.get("set-cookie", "")
        if set_cookie:
            lower_sc = set_cookie.lower()
            missing_flags = []
            if "httponly" not in lower_sc:
                missing_flags.append("HttpOnly")
            if "secure" not in lower_sc:
                missing_flags.append("Secure")
            if "samesite" not in lower_sc:
                missing_flags.append("SameSite")
            if missing_flags:
                findings.append(
                    {
                        "type": "insecure_cookie_flags",
                        "severity": "medium",
                        "title": "Cookie Missing Security Attributes",
                        "detail": f"Set-Cookie header is missing: {', '.join(missing_flags)}.",
                        "evidence": set_cookie[:200],
                        "confidence": 0.85,
                    }
                )

        # 3. Debug or internal headers exposed
        for h_name, h_val in norm_headers.items():
            if h_name.startswith(("x-debug", "x-internal", "x-aspnet-version", "x-powered-by")):
                findings.append(
                    {
                        "type": "debug_or_tech_header",
                        "severity": "low",
                        "title": f"Internal or Technology Header Exposed ({h_name})",
                        "detail": f"Response includes diagnostic/technology header '{h_name}: {h_val}'.",
                        "evidence": f"{h_name}: {h_val}",
                        "confidence": 0.80,
                    }
                )

        # 4. Unexpected 5xx or 200 containing error/exception/directory listing markers
        if status_code >= 500:
            findings.append(
                {
                    "type": "server_error_status",
                    "severity": "medium",
                    "title": f"Unhandled Server Error Response (HTTP {status_code})",
                    "detail": "Server returned a 5xx status code, indicating an unhandled exception or crash.",
                    "evidence": body_str[:200],
                    "confidence": 0.85,
                }
            )

        if "Index of /" in body_str and ("Parent Directory" in body_str or "<title>Index of" in body_str):
            findings.append(
                {
                    "type": "directory_listing",
                    "severity": "medium",
                    "title": "Open Directory Listing Detected",
                    "detail": "Response body appears to expose a web server directory index.",
                    "evidence": body_str[:200],
                    "confidence": 0.88,
                }
            )

        if '"__schema"' in body_str and '"queryType"' in body_str:
            findings.append(
                {
                    "type": "graphql_introspection",
                    "severity": "medium",
                    "title": "GraphQL Introspection Schema Exposed",
                    "detail": "Response contains full GraphQL __schema introspection metadata.",
                    "evidence": body_str[:200],
                    "confidence": 0.90,
                }
            )

        return findings

    def analyze_timing_anomalies(self, response_times: List[float]) -> List[Dict[str, Any]]:
        """
        Analyze response latency samples for timing side-channels or blind injection delays.

        Args:
            response_times: Sequence of response durations in seconds or milliseconds.

        Returns:
            List of timing anomaly findings.
        """
        if not response_times or len(response_times) < 3:
            return []

        clean_times = [float(t) for t in response_times if isinstance(t, (int, float)) and t >= 0]
        if len(clean_times) < 3:
            return []

        findings: List[Dict[str, Any]] = []
        mean_t = statistics.mean(clean_times)
        median_t = statistics.median(clean_times)
        stdev_t = statistics.stdev(clean_times)

        # Detect statistical outliers (potential blind SQLi / command injection / timing oracle)
        outliers: List[Tuple[int, float, float]] = []
        if stdev_t > 0:
            for idx, val in enumerate(clean_times):
                z = (val - mean_t) / stdev_t
                if z >= 2.2 and (median_t == 0 or val >= median_t * 2.5):
                    outliers.append((idx, val, round(z, 2)))

        if outliers:
            findings.append(
                {
                    "type": "timing_outlier",
                    "severity": "high" if any(o[1] >= max(3.0, median_t * 4) for o in outliers) else "medium",
                    "title": "Anomalous Response Timing Spike Detected",
                    "detail": (
                        f"Detected {len(outliers)} response(s) significantly slower than baseline "
                        f"(median={median_t:.3f}, mean={mean_t:.3f}, stdev={stdev_t:.3f}). "
                        "May indicate blind injection, ReDoS, or a timing side-channel."
                    ),
                    "evidence": f"Outliers (index, time, z-score): {outliers[:5]}",
                    "confidence": 0.78,
                }
            )

        # High relative variance can indicate unconstant-time auth / crypto comparisons
        if mean_t > 0 and (stdev_t / mean_t) > 0.75 and len(clean_times) >= 5 and not outliers:
            findings.append(
                {
                    "type": "high_timing_variance",
                    "severity": "low",
                    "title": "High Response Timing Variance",
                    "detail": (
                        f"Coefficient of variation is {stdev_t / mean_t:.2f}, "
                        "which may expose timing side-channels or resource contention."
                    ),
                    "evidence": f"min={min(clean_times):.3f}, max={max(clean_times):.3f}, stdev={stdev_t:.3f}",
                    "confidence": 0.62,
                }
            )

        return findings

    def detect_information_leakage(
        self,
        headers: Dict[str, Any],
        body: str,
    ) -> List[Dict[str, Any]]:
        """
        Detect stack traces, SQL errors, secrets, internal IPs, and file paths in responses.

        Args:
            headers: HTTP response headers dictionary.
            body: HTTP response body text.

        Returns:
            List of information leakage findings.
        """
        findings: List[Dict[str, Any]] = []
        header_blob = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        combined = f"{header_blob}\n{body or ''}"
        if not combined.strip():
            return findings

        for name, pat in self._stack_res:
            if pat is not None:
                m = pat.search(combined)
                if m:
                    findings.append(
                        {
                            "type": f"stack_trace_{name}",
                            "severity": "medium",
                            "title": f"Stack Trace Leaked ({name})",
                            "detail": "Application leaked an internal stack trace in the response.",
                            "evidence": m.group(0)[:200],
                            "confidence": 0.90,
                        }
                    )

        for pat in self._sql_res:
            if pat is not None:
                m = pat.search(combined)
                if m:
                    findings.append(
                        {
                            "type": "sql_error_leakage",
                            "severity": "high",
                            "title": "Database Error Message Exposed",
                            "detail": "Raw database error string detected in response, aiding SQL injection.",
                            "evidence": m.group(0)[:200],
                            "confidence": 0.92,
                        }
                    )
                    break

        for name, pat, sev in self._secret_res:
            if pat is not None:
                m = pat.search(combined)
                if m:
                    val = m.group(0)
                    redacted = val[:8] + "..." + val[-4:] if len(val) > 16 else val
                    findings.append(
                        {
                            "type": f"leak_{name}",
                            "severity": sev,
                            "title": f"Sensitive Data Exposure ({name})",
                            "detail": f"Detected potential {name.replace('_', ' ')} in HTTP response.",
                            "evidence": redacted,
                            "confidence": 0.85,
                        }
                    )

        return findings


# ---------------------------------------------------------------------------
# 3. EntropyAnalyzer
# ---------------------------------------------------------------------------


class EntropyAnalyzer:
    """Performs Shannon entropy, obfuscation, encoded payload, and steganography analysis."""

    _HEX_ESCAPE_RE = _safe_compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})")
    _OBFUSCATED_IDENT_RE = _safe_compile(r"\b_0x[0-9a-fA-F]{3,}\b")
    _BASE64_BLOB_RE = _safe_compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])")
    _HEX_BLOB_RE = _safe_compile(r"\b(?:0x)?([0-9a-fA-F]{32,})\b")
    _URL_ENCODED_CHAIN_RE = _safe_compile(r"(?:%[0-9a-fA-F]{2}){6,}")
    _ZERO_WIDTH_RE = _safe_compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
    _DATA_URI_RE = _safe_compile(r"data:(?:text/javascript|application/javascript|text/html)[^,]*,[^\s\"'`]{20,}", re.IGNORECASE)

    def calculate_entropy(self, data: str) -> float:
        """
        Calculate Shannon entropy (bits per character) of a string.

        Args:
            data: Input string.

        Returns:
            Shannon entropy in bits (0.0 for empty strings).
        """
        if not data:
            return 0.0
        length = len(data)
        counts = collections.Counter(data)
        entropy = 0.0
        for count in counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 4)

    def detect_obfuscation(self, js_code: str) -> List[Dict[str, Any]]:
        """
        Detect JavaScript obfuscation, packing, and high-entropy code blocks.

        Args:
            js_code: JavaScript source or bundle snippet.

        Returns:
            List of obfuscation findings.
        """
        if not js_code or not isinstance(js_code, str):
            return []

        findings: List[Dict[str, Any]] = []
        overall_entropy = self.calculate_entropy(js_code)
        has_dynamic_exec = bool(
            re.search(r"\b(?:eval|atob|fromCharCode)\s*\(|new\s+Function\s*\(", js_code)
        )

        # Normal minified/bundled JS (SVG paths, base64 icons, lookup tables) often reaches 5.5-5.9 bits/char.
        if len(js_code) >= 200 and (overall_entropy >= 6.1 or (overall_entropy >= 5.75 and has_dynamic_exec)):
            findings.append(
                {
                    "type": "high_entropy_script",
                    "severity": "medium",
                    "title": "High-Entropy JavaScript Code Detected",
                    "detail": (
                        f"Script Shannon entropy is {overall_entropy:.2f} bits/char "
                        "(typical readable JS is ~4.0-4.8), suggesting packing or encryption."
                    ),
                    "evidence": js_code[:160],
                    "confidence": 0.75,
                }
            )

        # Only flag actual obfuscated string sequences (\xNN runs or consecutive ASCII \u00XX escapes),
        # not standard Unicode character-class regex ranges like [\u00C0-\u00D6] in bundled libraries.
        obf_escape_runs = re.findall(r"(?:\\x[0-9a-fA-F]{2}|\\u00[2-7][0-9a-fA-F]){4,}", js_code)
        if len(obf_escape_runs) >= 3:
            findings.append(
                {
                    "type": "hex_unicode_escape_obfuscation",
                    "severity": "high",
                    "title": "Heavy Hex/Unicode Escape Obfuscation",
                    "detail": f"Found {len(obf_escape_runs)} consecutive hex/ASCII escape sequences used to hide strings.",
                    "evidence": " ".join(obf_escape_runs[:6]),
                    "confidence": 0.86,
                }
            )

        if self._OBFUSCATED_IDENT_RE is not None:
            obf_idents = self._OBFUSCATED_IDENT_RE.findall(js_code)
            if len(obf_idents) >= 3:
                findings.append(
                    {
                        "type": "obfuscator_identifiers",
                        "severity": "high",
                        "title": "Obfuscator-Style Hex Identifiers (_0x...)",
                        "detail": f"Detected {len(obf_idents)} '_0x...' identifiers characteristic of JS obfuscators.",
                        "evidence": ", ".join(obf_idents[:6]),
                        "confidence": 0.90,
                    }
                )

        # Require String.fromCharCode and eval/new Function near each other (not 100KB apart in unrelated libs)
        if re.search(
            r"(?:eval|new\s+Function)\s*\([^)]{0,200}String\.fromCharCode|"
            r"String\.fromCharCode\s*\([^;]{0,200}(?:eval|new\s+Function)\s*\(",
            js_code,
        ):
            findings.append(
                {
                    "type": "dynamic_charcode_exec",
                    "severity": "critical",
                    "title": "Dynamic Character-Code Execution Pattern",
                    "detail": "Combines String.fromCharCode directly with eval() or new Function() to execute hidden code.",
                    "evidence": "String.fromCharCode + eval/Function",
                    "confidence": 0.93,
                }
            )

        return findings

    def detect_encoded_payloads(self, code: str) -> List[Dict[str, Any]]:
        """
        Detect suspicious Base64, hexadecimal, and URL-encoded payloads in code.

        Args:
            code: Source code or text to inspect.

        Returns:
            List of encoded payload findings.
        """
        if not code or not isinstance(code, str):
            return []

        findings: List[Dict[str, Any]] = []

        if self._BASE64_BLOB_RE is not None:
            for m in self._BASE64_BLOB_RE.finditer(code):
                blob = m.group(1)
                ent = self.calculate_entropy(blob)
                if ent >= 4.2:
                    findings.append(
                        {
                            "type": "base64_encoded_payload",
                            "severity": "medium",
                            "title": "Suspicious High-Entropy Base64 Payload",
                            "detail": f"Found {len(blob)}-char Base64 string with entropy {ent:.2f}.",
                            "evidence": blob[:80] + ("..." if len(blob) > 80 else ""),
                            "confidence": 0.72,
                        }
                    )
                    if len(findings) >= 5:
                        break

        if self._HEX_BLOB_RE is not None:
            for m in self._HEX_BLOB_RE.finditer(code):
                blob = m.group(1)
                findings.append(
                    {
                        "type": "hex_encoded_payload",
                        "severity": "low",
                        "title": "Long Hex-Encoded String Detected",
                        "detail": f"Found {len(blob)}-char hexadecimal payload.",
                        "evidence": blob[:64] + ("..." if len(blob) > 64 else ""),
                        "confidence": 0.65,
                    }
                )
                break

        if self._URL_ENCODED_CHAIN_RE is not None:
            m = self._URL_ENCODED_CHAIN_RE.search(code)
            if m:
                decoded = urllib.parse.unquote(m.group(0))
                findings.append(
                    {
                        "type": "url_encoded_payload",
                        "severity": "medium",
                        "title": "Long URL-Encoded Payload Sequence",
                        "detail": "Detected consecutive percent-encoded sequences that may obscure an injection payload.",
                        "evidence": f"{m.group(0)[:60]} -> {decoded[:60]}",
                        "confidence": 0.75,
                    }
                )

        return findings

    def detect_steganographic_patterns(self, code: str) -> List[Dict[str, Any]]:
        """
        Detect invisible Unicode, bidi overrides, homoglyphs, and suspicious data URIs.

        Args:
            code: Source code or text to inspect.

        Returns:
            List of steganographic pattern findings.
        """
        if not code or not isinstance(code, str):
            return []

        findings: List[Dict[str, Any]] = []

        if self._ZERO_WIDTH_RE is not None:
            zw_matches = self._ZERO_WIDTH_RE.findall(code)
            if zw_matches:
                has_bidi = any("\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069" for ch in zw_matches)
                findings.append(
                    {
                        "type": "trojan_source_unicode" if has_bidi else "zero_width_steganography",
                        "severity": "high" if has_bidi else "medium",
                        "title": (
                            "Bidirectional Unicode Override (Trojan Source)"
                            if has_bidi
                            else "Invisible Zero-Width Unicode Characters Detected"
                        ),
                        "detail": (
                            f"Found {len(zw_matches)} invisible/bidi Unicode character(s) "
                            "which can hide malicious logic or disguise source code."
                        ),
                        "evidence": f"Codepoints: {[hex(ord(c)) for c in zw_matches[:6]]}",
                        "confidence": 0.94 if has_bidi else 0.85,
                    }
                )

        if self._DATA_URI_RE is not None:
            m = self._DATA_URI_RE.search(code)
            if m:
                findings.append(
                    {
                        "type": "executable_data_uri",
                        "severity": "high",
                        "title": "Executable Data URI Payload",
                        "detail": "Found an embedded JavaScript/HTML data URI that may bypass CSP or hide payloads.",
                        "evidence": m.group(0)[:120],
                        "confidence": 0.82,
                    }
                )

        # Check trailing whitespace binary steganography (lines ending with >= 8 spaces/tabs)
        suspicious_ws_lines = 0
        for line in code.splitlines():
            stripped = line.rstrip(" \t")
            trailing = len(line) - len(stripped)
            if trailing >= 8 and set(line[len(stripped):]) == {" ", "\t"}:
                suspicious_ws_lines += 1
        if suspicious_ws_lines >= 3:
            findings.append(
                {
                    "type": "whitespace_steganography",
                    "severity": "medium",
                    "title": "Suspicious Trailing Whitespace Pattern",
                    "detail": (
                        f"{suspicious_ws_lines} lines contain mixed trailing spaces and tabs, "
                        "a common whitespace steganography encoding."
                    ),
                    "evidence": f"{suspicious_ws_lines} affected lines",
                    "confidence": 0.74,
                }
            )

        return findings


# ---------------------------------------------------------------------------
# 4. SupplyChainAnalyzer
# ---------------------------------------------------------------------------


class SupplyChainAnalyzer:
    """Analyzes dependencies for typosquatting, dependency confusion, and malicious scripts."""

    _SUSPICIOUS_SCRIPT_RE = _safe_compile(
        r"(?:curl\s+|wget\s+|powershell|Invoke-WebRequest|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|eval\s*\(|base64\s+-d)"
    )

    def analyze_dependencies(
        self,
        package_json: Optional[Dict[str, Any]] = None,
        requirements: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Inspect npm package.json and/or Python requirements for supply-chain risks.

        Args:
            package_json: Parsed package.json dictionary.
            requirements: List of requirement specifier strings (e.g. from requirements.txt).

        Returns:
            List of supply-chain risk findings.
        """
        findings: List[Dict[str, Any]] = []

        if isinstance(package_json, dict):
            # Check lifecycle scripts
            scripts = package_json.get("scripts") or {}
            if isinstance(scripts, dict):
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    cmd = scripts.get(hook)
                    if isinstance(cmd, str) and self._SUSPICIOUS_SCRIPT_RE is not None:
                        if self._SUSPICIOUS_SCRIPT_RE.search(cmd):
                            findings.append(
                                {
                                    "type": "suspicious_install_script",
                                    "severity": "critical",
                                    "package": package_json.get("name", "unknown"),
                                    "title": f"Suspicious '{hook}' Lifecycle Script",
                                    "detail": f"Lifecycle hook '{hook}' executes remote fetch or dynamic shell/code.",
                                    "evidence": f"{hook}: {cmd[:200]}",
                                    "confidence": 0.90,
                                }
                            )

            # Check dependency sections
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = package_json.get(section) or {}
                if not isinstance(deps, dict):
                    continue
                for pkg, ver in deps.items():
                    ver_str = str(ver).strip()
                    if ver_str in ("*", "latest", "") or ver_str.startswith(("http://", "git+", "git://")):
                        findings.append(
                            {
                                "type": "unpinned_or_remote_dependency",
                                "severity": "medium",
                                "package": pkg,
                                "title": f"Unpinned or Remote Dependency '{pkg}'",
                                "detail": f"Dependency '{pkg}' uses version '{ver_str}' in {section}.",
                                "evidence": f"{pkg}: {ver_str}",
                                "confidence": 0.85,
                            }
                        )
                    targets = self.detect_typosquatting(pkg)
                    if targets:
                        findings.append(
                            {
                                "type": "potential_typosquatting",
                                "severity": "high",
                                "package": pkg,
                                "title": f"Potential Typosquatting Package '{pkg}'",
                                "detail": f"Package name '{pkg}' closely resembles popular package(s): {', '.join(targets)}.",
                                "evidence": f"{pkg} -> {targets}",
                                "confidence": 0.82,
                            }
                        )

        if isinstance(requirements, list):
            for req in requirements:
                if not isinstance(req, str):
                    continue
                line = req.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith(("http://", "https://", "git+")):
                    findings.append(
                        {
                            "type": "remote_python_dependency",
                            "severity": "medium",
                            "package": line[:80],
                            "title": "Remote URL Dependency in Requirements",
                            "detail": "Package is installed directly from a URL/VCS instead of a pinned index release.",
                            "evidence": line[:160],
                            "confidence": 0.84,
                        }
                    )
                    continue
                pkg_name = re.split(r"[=<>!~;\[\s]", line, maxsplit=1)[0].strip()
                if not pkg_name:
                    continue
                if "==" not in line:
                    findings.append(
                        {
                            "type": "unpinned_python_dependency",
                            "severity": "low",
                            "package": pkg_name,
                            "title": f"Unpinned Python Dependency '{pkg_name}'",
                            "detail": f"Requirement '{line}' does not pin an exact version with '=='.",
                            "evidence": line,
                            "confidence": 0.78,
                        }
                    )
                targets = self.detect_typosquatting(pkg_name)
                if targets:
                    findings.append(
                        {
                            "type": "potential_typosquatting",
                            "severity": "high",
                            "package": pkg_name,
                            "title": f"Potential Typosquatting Package '{pkg_name}'",
                            "detail": f"Package '{pkg_name}' closely resembles popular package(s): {', '.join(targets)}.",
                            "evidence": f"{pkg_name} -> {targets}",
                            "confidence": 0.82,
                        }
                    )

        return findings

    def detect_typosquatting(self, package_name: str) -> List[str]:
        """
        Check if a package name is suspiciously similar to well-known packages.

        Args:
            package_name: Package name to evaluate.

        Returns:
            List of popular package names that the input may be typosquatting.
        """
        if not package_name or not isinstance(package_name, str):
            return []

        norm = package_name.strip().lower()
        if norm.startswith("@") and "/" in norm:
            norm = norm.split("/", 1)[1]

        if norm in _POPULAR_PACKAGES:
            return []

        matches: List[str] = []
        for popular in _POPULAR_PACKAGES:
            if abs(len(norm) - len(popular)) > 3:
                continue
            # Hyphen/underscore swap
            if norm.replace("_", "-") == popular.replace("_", "-") and norm != popular:
                matches.append(popular)
                continue
            dist = _levenshtein_distance(norm, popular)
            threshold = 1 if len(popular) <= 5 else 2
            if 0 < dist <= threshold:
                matches.append(popular)

        return matches

    def check_dependency_confusion(
        self,
        internal_packages: List[str],
        public_packages: List[str],
    ) -> List[Dict[str, Any]]:
        """
        Detect dependency confusion risks where internal package names exist publicly.

        Args:
            internal_packages: List of internal/private package names.
            public_packages: List of known public registry package names.

        Returns:
            List of dependency confusion findings.
        """
        if not internal_packages:
            return []

        public_set: Set[str] = {str(p).strip().lower() for p in (public_packages or []) if p}
        findings: List[Dict[str, Any]] = []

        for pkg in internal_packages:
            if not isinstance(pkg, str) or not pkg.strip():
                continue
            clean = pkg.strip()
            lower = clean.lower()
            is_scoped = clean.startswith("@") and "/" in clean

            if lower in public_set:
                findings.append(
                    {
                        "type": "dependency_confusion_collision",
                        "severity": "critical",
                        "package": clean,
                        "title": f"Dependency Confusion Risk on '{clean}'",
                        "detail": (
                            f"Internal package '{clean}' also exists in the public registry list, "
                            "allowing an attacker's higher-version public package to be installed."
                        ),
                        "evidence": f"Collision: {clean}",
                        "confidence": 0.94,
                    }
                )
            elif not is_scoped:
                findings.append(
                    {
                        "type": "unscoped_internal_package",
                        "severity": "medium",
                        "package": clean,
                        "title": f"Unscoped Internal Package '{clean}'",
                        "detail": (
                            f"Internal package '{clean}' is unscoped, making it vulnerable to "
                            "public registry shadowing if not pinned to a private registry."
                        ),
                        "evidence": f"Unscoped name: {clean}",
                        "confidence": 0.76,
                    }
                )

        return findings


# ---------------------------------------------------------------------------
# 5. AttackSurfaceMapper
# ---------------------------------------------------------------------------


class AttackSurfaceMapper:
    """Maps application endpoints, inputs, auth controls, and weak points."""

    _EXPRESS_ROUTE_RE = _safe_compile(
        r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*['\"]([^'\"]+)['\"]([^\n]*)"
    )
    _PYTHON_ROUTE_RE = _safe_compile(
        r"@(?:app|router|bp)\.(route|get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]([^\n]*)"
    )
    _AUTH_HINT_RE = _safe_compile(
        r"(?i)\b(?:auth|authenticate|requireAuth|isAuthenticated|jwt|verifyToken|login_required|Depends\(|permission|role)\b"
    )
    _UPLOAD_HINT_RE = _safe_compile(r"(?i)\b(?:multer|upload|multipart|FileStorage|save_file|formidable)\b")
    _EXTERNAL_CALL_RE = _safe_compile(r"\b(?:fetch|axios|requests\.(?:get|post|put|delete)|httpx|urllib\.request)\s*\(")

    def map_attack_surface(
        self,
        code: str,
        endpoints: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        """
        Extract endpoints, authentication indicators, input vectors, and external calls.

        Args:
            code: Application source code.
            endpoints: Optional pre-discovered list of endpoint strings or dicts.

        Returns:
            Dictionary summarizing the mapped attack surface.
        """
        mapped_endpoints: List[Dict[str, Any]] = []
        auth_mechanisms: List[str] = []
        input_vectors: List[str] = []
        external_calls: List[str] = []
        file_operations: List[str] = []

        if endpoints:
            for ep in endpoints:
                if isinstance(ep, dict):
                    mapped_endpoints.append(
                        {
                            "method": str(ep.get("method", "GET")).upper(),
                            "path": str(ep.get("path", "/")),
                            "has_auth": bool(ep.get("has_auth", False)),
                            "line": ep.get("line", 0),
                        }
                    )
                elif isinstance(ep, str):
                    mapped_endpoints.append(
                        {"method": "UNKNOWN", "path": ep, "has_auth": False, "line": 0}
                    )

        if code and isinstance(code, str):
            lines = code.splitlines()
            for idx, line in enumerate(lines, start=1):
                if self._EXPRESS_ROUTE_RE is not None:
                    for m in self._EXPRESS_ROUTE_RE.finditer(line):
                        method = m.group(1).upper()
                        path = m.group(2)
                        rest = m.group(3)
                        has_auth = bool(self._AUTH_HINT_RE and self._AUTH_HINT_RE.search(rest))
                        mapped_endpoints.append(
                            {
                                "method": method,
                                "path": path,
                                "has_auth": has_auth,
                                "line": idx,
                            }
                        )
                if self._PYTHON_ROUTE_RE is not None:
                    for m in self._PYTHON_ROUTE_RE.finditer(line):
                        method = m.group(1).upper()
                        path = m.group(2)
                        # Check decorator line + next 2 lines for auth hints
                        window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
                        has_auth = bool(self._AUTH_HINT_RE and self._AUTH_HINT_RE.search(window))
                        mapped_endpoints.append(
                            {
                                "method": "ANY" if method == "ROUTE" else method,
                                "path": path,
                                "has_auth": has_auth,
                                "line": idx,
                            }
                        )

                if self._AUTH_HINT_RE is not None and self._AUTH_HINT_RE.search(line):
                    auth_mechanisms.append(line.strip()[:120])
                if self._UPLOAD_HINT_RE is not None and self._UPLOAD_HINT_RE.search(line):
                    file_operations.append(f"L{idx}: {line.strip()[:120]}")
                if self._EXTERNAL_CALL_RE is not None and self._EXTERNAL_CALL_RE.search(line):
                    external_calls.append(f"L{idx}: {line.strip()[:120]}")

            for src_name, pat in DataFlowAnalyzer.SOURCES:
                if re.search(pat, code):
                    input_vectors.append(src_name)

        return {
            "endpoints": mapped_endpoints,
            "auth_mechanisms": auth_mechanisms[:20],
            "input_vectors": list(dict.fromkeys(input_vectors)),
            "external_calls": external_calls[:20],
            "file_operations": file_operations[:20],
            "summary": {
                "endpoint_count": len(mapped_endpoints),
                "unauthenticated_endpoints": sum(
                    1 for ep in mapped_endpoints if not ep.get("has_auth")
                ),
                "input_vector_count": len(set(input_vectors)),
                "external_call_count": len(external_calls),
            },
        }

    def identify_weak_points(self, attack_surface: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Identify architectural weak points from a mapped attack surface.

        Args:
            attack_surface: Output dictionary from :meth:`map_attack_surface`.

        Returns:
            List of weak point findings.
        """
        if not isinstance(attack_surface, dict):
            return []

        weak_points: List[Dict[str, Any]] = []
        endpoints = attack_surface.get("endpoints") or []

        sensitive_path_re = _safe_compile(r"(?i)(?:admin|debug|internal|config|metrics|graphql|upload|delete|reset|token)")

        for ep in endpoints:
            if not isinstance(ep, dict):
                continue
            path = str(ep.get("path", ""))
            method = str(ep.get("method", "UNKNOWN")).upper()
            has_auth = bool(ep.get("has_auth", False))
            line = ep.get("line", 0)

            if not has_auth and sensitive_path_re and sensitive_path_re.search(path):
                weak_points.append(
                    {
                        "type": "unauthenticated_sensitive_endpoint",
                        "severity": "high",
                        "title": f"Unauthenticated Sensitive Endpoint ({method} {path})",
                        "detail": f"Endpoint '{method} {path}' appears sensitive but has no detected auth middleware.",
                        "evidence": f"{method} {path} (line {line})",
                        "confidence": 0.78,
                    }
                )
            elif not has_auth and method in ("POST", "PUT", "PATCH", "DELETE"):
                weak_points.append(
                    {
                        "type": "unauthenticated_mutating_endpoint",
                        "severity": "medium",
                        "title": f"Unauthenticated State-Changing Endpoint ({method} {path})",
                        "detail": f"Mutating endpoint '{method} {path}' lacks visible authentication middleware.",
                        "evidence": f"{method} {path} (line {line})",
                        "confidence": 0.70,
                    }
                )

        if attack_surface.get("file_operations") and not attack_surface.get("auth_mechanisms"):
            weak_points.append(
                {
                    "type": "unprotected_file_upload",
                    "severity": "high",
                    "title": "File Upload Handling Without Detected Authentication",
                    "detail": "File upload/save primitives were found without accompanying auth controls.",
                    "evidence": str(attack_surface["file_operations"][0]),
                    "confidence": 0.74,
                }
            )

        return weak_points


# ---------------------------------------------------------------------------
# 6. ZeroDayDetector
# ---------------------------------------------------------------------------


class ZeroDayDetector:
    """
    Unified zero-day / novel vulnerability detector orchestrating taint flow,
    behavioral anomaly, entropy/obfuscation, supply chain, and attack surface analysis.
    """

    def __init__(self, data_dir: Optional[str] = None) -> None:
        """
        Initialize the ZeroDayDetector and its sub-analyzers.

        Args:
            data_dir: Optional directory for persisting learned baselines and stats.
        """
        self.data_dir = data_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
        self.data_flow = DataFlowAnalyzer()
        self.behavior = BehaviorAnalyzer()
        self.entropy = EntropyAnalyzer()
        self.supply_chain = SupplyChainAnalyzer()
        self.attack_surface = AttackSurfaceMapper()

        self._stats: Dict[str, Any] = {
            "scans_completed": 0,
            "total_findings": 0,
            "by_severity": collections.Counter(),
            "by_category": collections.Counter(),
            "learned_samples": 0,
            "false_positives_suppressed": 0,
            "last_retrain": None,
        }
        self._suppressed_signatures: Set[str] = set()
        self._learned_patterns: List[Dict[str, Any]] = []
        self._timing_baseline: List[float] = []
        self._load_state()

    def _state_file(self) -> str:
        """Return path to persisted detector state JSON."""
        return os.path.join(self.data_dir, "zero_day_state.json")

    def _load_state(self) -> None:
        """Load persisted state if available; fail silently on read errors."""
        path = self._state_file()
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self._suppressed_signatures = set(data.get("suppressed_signatures", []))
                self._learned_patterns = list(data.get("learned_patterns", []))
                self._timing_baseline = list(data.get("timing_baseline", []))
                saved_stats = data.get("stats", {})
                self._stats["scans_completed"] = int(saved_stats.get("scans_completed", 0))
                self._stats["total_findings"] = int(saved_stats.get("total_findings", 0))
                self._stats["learned_samples"] = int(saved_stats.get("learned_samples", 0))
                self._stats["false_positives_suppressed"] = int(
                    saved_stats.get("false_positives_suppressed", 0)
                )
                self._stats["last_retrain"] = saved_stats.get("last_retrain")
                self._stats["by_severity"] = collections.Counter(saved_stats.get("by_severity", {}))
                self._stats["by_category"] = collections.Counter(saved_stats.get("by_category", {}))
        except Exception as exc:
            logger.debug("Could not load zero-day state from %s: %s", path, exc)

    def _save_state(self) -> None:
        """Persist detector state to disk."""
        try:
            os.makedirs(self.data_dir, exist_ok=True)
            payload = {
                "suppressed_signatures": sorted(self._suppressed_signatures),
                "learned_patterns": self._learned_patterns[-200:],
                "timing_baseline": self._timing_baseline[-500:],
                "stats": {
                    "scans_completed": self._stats["scans_completed"],
                    "total_findings": self._stats["total_findings"],
                    "learned_samples": self._stats["learned_samples"],
                    "false_positives_suppressed": self._stats["false_positives_suppressed"],
                    "last_retrain": self._stats["last_retrain"],
                    "by_severity": dict(self._stats["by_severity"]),
                    "by_category": dict(self._stats["by_category"]),
                },
            }
            with open(self._state_file(), "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
        except Exception as exc:
            logger.warning("Failed to save zero-day state: %s", exc)

    async def analyze_for_novel_vulns(
        self,
        code: Optional[str] = None,
        headers: Optional[Dict[str, Any]] = None,
        js_bundles: Optional[List[str]] = None,
        response_times: Optional[List[float]] = None,
        config: Optional[Dict[str, Any]] = None,
        dependencies: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Run all relevant heuristic analyzers to discover novel vulnerabilities.

        Args:
            code: Source code or HTTP response body text.
            headers: HTTP response headers dictionary.
            js_bundles: List of JavaScript bundle strings to inspect for obfuscation.
            response_times: List of observed response latencies.
            config: Application configuration dictionary (for insecure settings/URLs).
            dependencies: Dict with optional 'package_json', 'requirements',
                'internal_packages', and 'public_packages'.

        Returns:
            List of raw novel vulnerability finding dictionaries.
        """
        raw_findings: List[Dict[str, Any]] = []

        # 1. Taint & Data-Flow Analysis
        if code:
            try:
                taint_flows = self.data_flow.analyze_taint_flow(code)
                unsanitized = self.data_flow.find_unsanitized_paths(taint_flows)
                for path in unsanitized:
                    raw_findings.append(
                        {
                            "category": path.get("sink_category", "taint_flow"),
                            "severity": path.get("severity", "high"),
                            "title": f"Unsanitized Data Flow: {path.get('source')} -> {path.get('sink')}",
                            "technical_detail": path.get("risk_reason", ""),
                            "business_impact": (
                                f"Untrusted input can reach {path.get('sink')}, enabling "
                                f"{str(path.get('sink_category', 'exploitation')).replace('_', ' ')}."
                            ),
                            "evidence": f"Line {path.get('line_number')}: {path.get('code_snippet')}",
                            "confidence": path.get("confidence", 0.8),
                        }
                    )
            except Exception as exc:
                logger.warning("DataFlowAnalyzer failed: %s", exc)

            # 2. Attack Surface Mapping
            try:
                surface = self.attack_surface.map_attack_surface(code)
                for wp in self.attack_surface.identify_weak_points(surface):
                    raw_findings.append(
                        {
                            "category": "attack_surface",
                            "severity": wp.get("severity", "medium"),
                            "title": wp.get("title", "Attack Surface Weak Point"),
                            "technical_detail": wp.get("detail", ""),
                            "business_impact": "Exposed or unauthenticated endpoints increase unauthorized access risk.",
                            "evidence": wp.get("evidence", ""),
                            "confidence": wp.get("confidence", 0.72),
                        }
                    )
            except Exception as exc:
                logger.warning("AttackSurfaceMapper failed: %s", exc)

            # 3. Entropy, Encoded Payloads & Steganography on code
            try:
                for item in self.entropy.detect_encoded_payloads(code):
                    raw_findings.append(
                        {
                            "category": "obfuscation",
                            "severity": item.get("severity", "medium"),
                            "title": item.get("title", "Encoded Payload"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Hidden or encoded payloads may conceal backdoors or malicious logic.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.7),
                        }
                    )
                for item in self.entropy.detect_steganographic_patterns(code):
                    raw_findings.append(
                        {
                            "category": "steganography",
                            "severity": item.get("severity", "medium"),
                            "title": item.get("title", "Steganographic Pattern"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Invisible characters or hidden encodings can bypass code review.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.8),
                        }
                    )
            except Exception as exc:
                logger.warning("EntropyAnalyzer on code failed: %s", exc)

        # 4. JS Bundle Obfuscation Analysis
        if js_bundles:
            for idx, bundle in enumerate(js_bundles):
                if not isinstance(bundle, str):
                    continue
                try:
                    for item in self.entropy.detect_obfuscation(bundle):
                        raw_findings.append(
                            {
                                "category": "obfuscation",
                                "severity": item.get("severity", "medium"),
                                "title": item.get("title", "JS Obfuscation"),
                                "technical_detail": f"[Bundle #{idx + 1}] {item.get('detail', '')}",
                                "business_impact": "Obfuscated client-side code may hide malicious skimmers or exfiltration.",
                                "evidence": item.get("evidence", ""),
                                "confidence": item.get("confidence", 0.75),
                            }
                        )
                except Exception as exc:
                    logger.warning("EntropyAnalyzer on JS bundle failed: %s", exc)

        # 5. Behavioral & Information Leakage Analysis
        if headers is not None or code:
            try:
                hdrs = headers or {}
                body = code or ""
                if headers is not None:
                    for item in self.behavior.analyze_response_anomalies(hdrs, body):
                        raw_findings.append(
                            {
                                "category": "behavioral_anomaly",
                                "severity": item.get("severity", "medium"),
                                "title": item.get("title", "Response Anomaly"),
                                "technical_detail": item.get("detail", ""),
                                "business_impact": "Misconfigured or anomalous responses weaken defense-in-depth.",
                                "evidence": item.get("evidence", ""),
                                "confidence": item.get("confidence", 0.8),
                            }
                        )
                for item in self.behavior.detect_information_leakage(hdrs, body):
                    raw_findings.append(
                        {
                            "category": "information_leakage",
                            "severity": item.get("severity", "medium"),
                            "title": item.get("title", "Information Leakage"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Leaked internals or credentials assist attackers in targeted exploitation.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.85),
                        }
                    )
            except Exception as exc:
                logger.warning("BehaviorAnalyzer failed: %s", exc)

        # 6. Timing Anomalies
        if response_times:
            try:
                for item in self.behavior.analyze_timing_anomalies(response_times):
                    raw_findings.append(
                        {
                            "category": "timing_anomaly",
                            "severity": item.get("severity", "medium"),
                            "title": item.get("title", "Timing Anomaly"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Timing variations can expose blind injection or side-channel oracles.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.75),
                        }
                    )
            except Exception as exc:
                logger.warning("Timing analysis failed: %s", exc)

        # 7. Supply Chain Analysis
        if isinstance(dependencies, dict):
            try:
                pkg_json = dependencies.get("package_json")
                reqs = dependencies.get("requirements")
                for item in self.supply_chain.analyze_dependencies(pkg_json, reqs):
                    raw_findings.append(
                        {
                            "category": "supply_chain",
                            "severity": item.get("severity", "medium"),
                            "title": item.get("title", "Supply Chain Risk"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Compromised or typosquatted dependencies can execute arbitrary code.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.8),
                        }
                    )
                internal_pkgs = dependencies.get("internal_packages") or []
                public_pkgs = dependencies.get("public_packages") or []
                for item in self.supply_chain.check_dependency_confusion(internal_pkgs, public_pkgs):
                    raw_findings.append(
                        {
                            "category": "supply_chain",
                            "severity": item.get("severity", "high"),
                            "title": item.get("title", "Dependency Confusion"),
                            "technical_detail": item.get("detail", ""),
                            "business_impact": "Attackers can hijack internal package resolution via public registries.",
                            "evidence": item.get("evidence", ""),
                            "confidence": item.get("confidence", 0.85),
                        }
                    )
            except Exception as exc:
                logger.warning("SupplyChainAnalyzer failed: %s", exc)

        # 8. Config Anomaly Checks
        if isinstance(config, dict):
            if config.get("debug") is True or str(config.get("DEBUG", "")).lower() == "true":
                raw_findings.append(
                    {
                        "category": "misconfiguration",
                        "severity": "high",
                        "title": "Debug Mode Enabled in Configuration",
                        "technical_detail": "Configuration sets debug=True, which often exposes stack traces and interactive consoles.",
                        "business_impact": "Debug mode in production can lead to full application compromise.",
                        "evidence": "debug=True",
                        "confidence": 0.90,
                    }
                )
            if config.get("verify_ssl") is False or config.get("rejectUnauthorized") is False:
                raw_findings.append(
                    {
                        "category": "misconfiguration",
                        "severity": "high",
                        "title": "TLS Certificate Verification Disabled",
                        "technical_detail": "Configuration disables TLS certificate validation (verify_ssl/rejectUnauthorized=False).",
                        "business_impact": "Exposes outbound connections to man-in-the-middle interception.",
                        "evidence": "verify_ssl=False / rejectUnauthorized=False",
                        "confidence": 0.92,
                    }
                )

        # Yield control briefly so this method behaves cleanly as an async coroutine
        await asyncio.sleep(0)
        return raw_findings

    async def analyze(
        self,
        code: Optional[str] = None,
        url: Optional[str] = None,
        headers: Optional[Dict[str, Any]] = None,
        js_bundles: Optional[List[str]] = None,
        config: Optional[Dict[str, Any]] = None,
        dependencies: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Analyze inputs for novel/zero-day vulnerabilities and return normalized findings.

        Delegates to :meth:`analyze_for_novel_vulns` and normalizes each finding
        with ``id``, ``title``, ``severity``, ``category``, ``technical_detail``,
        ``business_impact``, ``evidence``, ``confidence``,
        ``source="zero_day_detector"``, and ``is_zero_day=True``.
        """
        raw_findings = await self.analyze_for_novel_vulns(
            code=code,
            headers=headers,
            js_bundles=js_bundles,
            config=config,
            dependencies=dependencies,
        )

        # Optional URL-level heuristic check
        if url and isinstance(url, str):
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
                raw_findings.append(
                    {
                        "category": "transport_security",
                        "severity": "medium",
                        "title": "Cleartext HTTP Target URL",
                        "technical_detail": f"Target URL '{url}' uses unencrypted HTTP instead of HTTPS.",
                        "business_impact": "Traffic may be intercepted or modified in transit.",
                        "evidence": url,
                        "confidence": 0.88,
                    }
                )

        normalized: List[Dict[str, Any]] = []
        seen_ids: Set[str] = set()

        for item in raw_findings:
            title = str(item.get("title", "Novel Vulnerability Detected"))
            category = str(item.get("category", "novel_vulnerability"))
            evidence = str(item.get("evidence", ""))
            fid = _stable_id("zd", category, title, evidence[:80])

            if fid in seen_ids or fid in self._suppressed_signatures:
                if fid in self._suppressed_signatures:
                    self._stats["false_positives_suppressed"] += 1
                continue
            seen_ids.add(fid)

            severity = str(item.get("severity", "medium")).lower()
            if severity not in _SEVERITY_ORDER:
                severity = "medium"

            finding = {
                "id": fid,
                "title": title,
                "severity": severity,
                "category": category,
                "technical_detail": str(item.get("technical_detail", "")),
                "business_impact": str(
                    item.get(
                        "business_impact",
                        "Potential novel vulnerability requiring manual security review.",
                    )
                ),
                "evidence": evidence,
                "confidence": round(float(item.get("confidence", 0.75)), 2),
                "source": "zero_day_detector",
                "is_zero_day": True,
            }
            normalized.append(finding)
            self._stats["by_severity"][severity] += 1
            self._stats["by_category"][category] += 1

        self._stats["scans_completed"] += 1
        self._stats["total_findings"] += len(normalized)
        normalized.sort(
            key=lambda f: (_SEVERITY_ORDER.get(f["severity"], 0), f["confidence"]),
            reverse=True,
        )
        return normalized

    async def learn(self, scan_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update detector baselines and false-positive suppression from scan feedback.

        Args:
            scan_result: Dictionary containing optional 'false_positives' (list of IDs),
                'confirmed_findings' (list of dicts), and 'response_times' (list of floats).

        Returns:
            Summary dictionary of what was learned.
        """
        if not isinstance(scan_result, dict):
            return {"status": "ignored", "reason": "scan_result must be a dict"}

        fp_added = 0
        for fp_id in scan_result.get("false_positives") or []:
            if isinstance(fp_id, str) and fp_id not in self._suppressed_signatures:
                self._suppressed_signatures.add(fp_id)
                fp_added += 1

        patterns_added = 0
        for finding in scan_result.get("confirmed_findings") or []:
            if isinstance(finding, dict):
                self._learned_patterns.append(
                    {
                        "category": finding.get("category", "unknown"),
                        "title": finding.get("title", ""),
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    }
                )
                patterns_added += 1

        times_added = 0
        for t in scan_result.get("response_times") or []:
            if isinstance(t, (int, float)) and t >= 0:
                self._timing_baseline.append(float(t))
                times_added += 1

        self._stats["learned_samples"] += fp_added + patterns_added + times_added
        self._save_state()
        await asyncio.sleep(0)

        return {
            "status": "learned",
            "false_positives_added": fp_added,
            "patterns_added": patterns_added,
            "timing_samples_added": times_added,
            "total_learned_samples": self._stats["learned_samples"],
        }

    def get_stats(self) -> Dict[str, Any]:
        """Return current detector statistics and learned state counts."""
        return {
            "scans_completed": self._stats["scans_completed"],
            "total_findings": self._stats["total_findings"],
            "by_severity": dict(self._stats["by_severity"]),
            "by_category": dict(self._stats["by_category"]),
            "learned_samples": self._stats["learned_samples"],
            "false_positives_suppressed": self._stats["false_positives_suppressed"],
            "suppressed_signature_count": len(self._suppressed_signatures),
            "learned_pattern_count": len(self._learned_patterns),
            "timing_baseline_samples": len(self._timing_baseline),
            "last_retrain": self._stats["last_retrain"],
        }

    async def retrain(self) -> Dict[str, Any]:
        """
        Recompute adaptive baselines from accumulated feedback and persist state.

        Returns:
            Dictionary describing the retrain outcome and updated metrics.
        """
        started = time.monotonic()
        baseline_median = (
            round(statistics.median(self._timing_baseline), 4)
            if self._timing_baseline
            else None
        )
        # Keep baseline bounded to most recent 500 samples
        if len(self._timing_baseline) > 500:
            self._timing_baseline = self._timing_baseline[-500:]

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self._stats["last_retrain"] = now_iso
        self._save_state()
        await asyncio.sleep(0)

        return {
            "status": "retrained",
            "timestamp": now_iso,
            "duration_seconds": round(time.monotonic() - started, 4),
            "timing_baseline_median": baseline_median,
            "suppressed_signatures": len(self._suppressed_signatures),
            "learned_patterns": len(self._learned_patterns),
        }


__all__ = [
    "DataFlowAnalyzer",
    "BehaviorAnalyzer",
    "EntropyAnalyzer",
    "SupplyChainAnalyzer",
    "AttackSurfaceMapper",
    "ZeroDayDetector",
]
