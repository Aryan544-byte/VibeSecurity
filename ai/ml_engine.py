"""
VibeSecurity ML Engine — anomaly detection & vulnerability classification.

Every algorithm is implemented from scratch using only the Python standard
library (math, random, collections, json, os, logging, pickle, hashlib, re,
statistics, time).  No external ML packages are required.
"""

from __future__ import annotations

import ast
import hashlib
import json
import logging
import math
import os
import pickle
import random
import re
import statistics
import time
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np  # type: ignore
except ImportError:
    np = None  # type: ignore

try:
    from sklearn.ensemble import IsolationForest as _SkIsolationForest  # type: ignore
except ImportError:
    _SkIsolationForest = None  # type: ignore

try:
    import lightgbm as lgb  # type: ignore
except ImportError:
    lgb = None  # type: ignore

try:
    import xgboost as xgb  # type: ignore
except ImportError:
    xgb = None  # type: ignore

try:
    from catboost import CatBoostClassifier  # type: ignore
except ImportError:
    CatBoostClassifier = None  # type: ignore

try:
    import torch  # type: ignore
except ImportError:
    torch = None  # type: ignore

logger = logging.getLogger(__name__)


def available_ml_backends() -> Dict[str, bool]:
    """Report which modern tabular/deep ML libraries are installed in this runtime."""
    return {
        "numpy": np is not None,
        "sklearn": _SkIsolationForest is not None,
        "lightgbm": lgb is not None,
        "xgboost": xgb is not None,
        "catboost": CatBoostClassifier is not None,
        "torch": torch is not None,
    }

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DANGEROUS_FUNCTIONS = [
    "eval", "exec", "innerHTML", "document.write", "child_process",
    "subprocess", "os.system", "os.popen", "Function(",
]

DANGEROUS_IMPORTS = [
    "subprocess", "os", "shutil", "ctypes", "importlib",
    "pickle", "shelve", "marshal", "tempfile",
]

WEAK_CRYPTO = [
    "md5", "sha1", "des", "rc4", "rot13",
]

STRONG_CRYPTO = [
    "sha256", "sha512", "aes", "rsa", "hmac", "bcrypt", "argon2", "scrypt",
]

SECRET_PATTERNS = [
    r"""(?:password|passwd|pwd|secret|api_key|apikey|token|access_key|private_key)\s*[:=]\s*['"][^'"]{4,}['"]""",
    r"""(?:AWS|aws)[A-Za-z0-9/+=]{20,}""",
    r"""ghp_[A-Za-z0-9]{36}""",
    r"""-----BEGIN (?:RSA |EC )?PRIVATE KEY-----""",
]

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
]

INTERNAL_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)


# ======================================================================== #
#  1.  FeatureExtractor                                                     #
# ======================================================================== #

class FeatureExtractor:
    """Extracts numeric / boolean feature vectors from code, HTTP, or config."""

    # ------------------------------------------------------------------ #
    #  Code features                                                      #
    # ------------------------------------------------------------------ #

    def extract_code_features(self, code: str) -> Dict[str, float]:
        lines = code.splitlines()
        line_count = len(lines)
        avg_line_length = (
            statistics.mean(len(l) for l in lines) if lines else 0.0
        )

        code_lower = code.lower()

        dangerous_function_count = sum(
            len(re.findall(re.escape(fn), code, re.IGNORECASE))
            for fn in DANGEROUS_FUNCTIONS
        )

        input_patterns = [
            r"input\s*\(", r"request\.", r"req\.", r"argv",
            r"getenv", r"stdin", r"prompt\s*\(",
            r"\.query\b", r"\.body\b", r"\.params\b",
        ]
        input_handling_count = sum(
            len(re.findall(p, code)) for p in input_patterns
        )

        auth_patterns = [
            r"authenticate", r"is_authenticated", r"login_required",
            r"@auth", r"check_password", r"verify_token",
            r"jwt\.verify", r"requireAuth", r"isLoggedIn",
        ]
        auth_check_present = float(
            any(re.search(p, code, re.IGNORECASE) for p in auth_patterns)
        )

        enc_patterns = [
            r"encrypt", r"decrypt", r"cipher", r"aes",
            r"rsa", r"hmac", r"bcrypt", r"argon2", r"scrypt",
            r"hashlib", r"crypto\.",
        ]
        encryption_used = float(
            any(re.search(p, code, re.IGNORECASE) for p in enc_patterns)
        )

        hardcoded_secrets_count = sum(
            len(re.findall(p, code, re.IGNORECASE)) for p in SECRET_PATTERNS
        )

        sql_patterns = [
            r"SELECT\s.+FROM", r"INSERT\s+INTO", r"UPDATE\s.+SET",
            r"DELETE\s+FROM", r"DROP\s+TABLE", r"CREATE\s+TABLE",
            r"\.execute\s*\(", r"\.query\s*\(",
        ]
        sql_query_count = sum(
            len(re.findall(p, code, re.IGNORECASE)) for p in sql_patterns
        )

        eval_usage = float(bool(re.search(r"\beval\s*\(", code)))
        exec_usage = float(bool(re.search(r"\bexec\s*\(", code)))
        innerHTML_usage = float("innerhtml" in code_lower)

        user_input_sinks = sum(
            len(re.findall(p, code, re.IGNORECASE))
            for p in [
                r"document\.write", r"\.innerHTML\s*=",
                r"v-html", r"dangerouslySetInnerHTML",
                r"\$\(.*\)\.html\(",
            ]
        )

        sanitize_patterns = [
            r"escape", r"sanitize", r"htmlentities",
            r"encode", r"strip_tags", r"clean", r"purify",
            r"DOMPurify", r"bleach",
        ]
        sanitization_present = float(
            any(re.search(p, code, re.IGNORECASE) for p in sanitize_patterns)
        )

        error_patterns = [
            r"\btry\b", r"\bcatch\b", r"\bexcept\b",
            r"\bfinally\b", r"\.catch\s*\(", r"onerror",
        ]
        error_handling_coverage = min(
            sum(len(re.findall(p, code)) for p in error_patterns)
            / max(line_count, 1)
            * 10,
            1.0,
        )

        comment_chars = sum(
            len(l.strip())
            for l in lines
            if l.strip().startswith("#")
            or l.strip().startswith("//")
            or l.strip().startswith("/*")
            or l.strip().startswith("*")
        )
        total_chars = max(len(code), 1)
        comment_ratio = comment_chars / total_chars

        # Simple cyclomatic-ish complexity proxy
        branch_keywords = [
            r"\bif\b", r"\belif\b", r"\belse\b",
            r"\bfor\b", r"\bwhile\b", r"\bcase\b",
            r"\bswitch\b", r"\bcatch\b", r"\btry\b",
            r"\?\s*.*\s*:",
        ]
        complexity_score = sum(
            len(re.findall(p, code)) for p in branch_keywords
        )

        import_patterns = [r"^\s*import\s", r"^\s*from\s+\S+\s+import",
                           r"\brequire\s*\(", r"\bimport\s*\("]
        import_count = sum(
            len(re.findall(p, code, re.MULTILINE)) for p in import_patterns
        )

        dangerous_import_count = sum(
            1
            for di in DANGEROUS_IMPORTS
            if re.search(rf"\b{re.escape(di)}\b", code)
        )

        file_ops = [
            r"open\s*\(", r"readFile", r"writeFile",
            r"fs\.", r"fopen", r"fwrite", r"fread",
            r"with\s+open",
        ]
        file_operation_count = sum(
            len(re.findall(p, code)) for p in file_ops
        )

        net_patterns = [
            r"requests?\.", r"urllib", r"http\.client",
            r"fetch\s*\(", r"XMLHttpRequest",
            r"axios", r"\.get\s*\(", r"\.post\s*\(",
            r"socket\.", r"aiohttp",
        ]
        network_call_count = sum(
            len(re.findall(p, code)) for p in net_patterns
        )

        crypto_usage_weak = sum(
            1 for w in WEAK_CRYPTO if w in code_lower
        )
        crypto_usage_strong = sum(
            1 for s in STRONG_CRYPTO if s in code_lower
        )

        features = {
            "line_count": float(line_count),
            "avg_line_length": avg_line_length,
            "dangerous_function_count": float(dangerous_function_count),
            "input_handling_count": float(input_handling_count),
            "auth_check_present": auth_check_present,
            "encryption_used": encryption_used,
            "hardcoded_secrets_count": float(hardcoded_secrets_count),
            "sql_query_count": float(sql_query_count),
            "eval_usage": eval_usage,
            "exec_usage": exec_usage,
            "innerHTML_usage": innerHTML_usage,
            "user_input_sinks": float(user_input_sinks),
            "sanitization_present": sanitization_present,
            "error_handling_coverage": error_handling_coverage,
            "comment_ratio": comment_ratio,
            "complexity_score": float(complexity_score),
            "import_count": float(import_count),
            "dangerous_import_count": float(dangerous_import_count),
            "file_operation_count": float(file_operation_count),
            "network_call_count": float(network_call_count),
            "crypto_usage_weak": float(crypto_usage_weak),
            "crypto_usage_strong": float(crypto_usage_strong),
        }
        features.update(self.extract_ast_and_sink_features(code))
        return features

    def extract_ast_and_sink_features(self, code: str) -> Dict[str, float]:
        """Extract AST, sink-vs-guard contrast, and entropy features for tabular GBDT models."""
        ast_parsed = 0.0
        ast_call_count = 0
        ast_dynamic_sink_arg = 0.0
        ast_safe_subprocess = 0.0
        ast_literal_eval_or_json = 0.0

        _sink_call_names = {"execute", "executemany", "raw", "system", "popen", "eval", "exec", "loads"}
        try:
            tree = ast.parse(code)
            ast_parsed = 1.0
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    ast_call_count += 1
                    fn_name = ""
                    if isinstance(node.func, ast.Name):
                        fn_name = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        fn_name = node.func.attr
                    fn_low = fn_name.lower()

                    if fn_low in ("literal_eval", "loads") and isinstance(node.func, ast.Attribute):
                        owner = getattr(node.func.value, "id", "")
                        if (owner == "ast" and fn_low == "literal_eval") or (owner == "json" and fn_low == "loads"):
                            ast_literal_eval_or_json = 1.0

                    if fn_low in ("run", "popen", "call") and isinstance(node.func, ast.Attribute):
                        if getattr(node.func.value, "id", "") == "subprocess":
                            has_shell_true = any(
                                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                                for kw in node.keywords
                            )
                            if node.args and isinstance(node.args[0], ast.List) and not has_shell_true:
                                ast_safe_subprocess = 1.0
                            elif has_shell_true or (node.args and isinstance(node.args[0], (ast.BinOp, ast.JoinedStr))):
                                ast_dynamic_sink_arg = 1.0

                    if fn_low in _sink_call_names and node.args:
                        first_arg = node.args[0]
                        if isinstance(first_arg, (ast.BinOp, ast.JoinedStr, ast.Name, ast.Subscript)):
                            ast_dynamic_sink_arg = 1.0
                        elif isinstance(first_arg, ast.Call) and isinstance(first_arg.func, ast.Attribute):
                            if first_arg.func.attr == "format":
                                ast_dynamic_sink_arg = 1.0
        except (SyntaxError, ValueError, RecursionError):
            # JS/TS fallback for call density
            ast_call_count = len(re.findall(r"\b[A-Za-z_$][\w$]*\s*\(", code))

        sql_unsafe_interp = float(bool(
            re.search(
                r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,120}(?:\+\s*[A-Za-z_$]|\$\{|\.format\s*\()"
                r"|[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*%"
                r"|(?:execute|query)\s*\(\s*(?:f[\"']|[^\n,)]*\+\s*[A-Za-z_$])",
                code,
                re.IGNORECASE,
            )
        ))
        sql_parameterized = float(bool(
            re.search(
                r"(?:execute|query)\s*\(\s*[\"'][^\"']*(?:\?|\$\d+|%s)[^\"']*[\"']\s*,\s*[\[\(]",
                code,
                re.IGNORECASE,
            )
        ))
        cmdi_shell_sink = float(bool(
            re.search(r"\bos\.system\s*\(|\bexecSync?\s*\(|shell\s*[:=]\s*True", code, re.IGNORECASE)
            and not re.search(r"\bexecFile\b", code)
        ))
        cmdi_safe_exec = float(bool(re.search(r"\bexecFile(?:Sync)?\s*\(|subprocess\.run\s*\(\s*\[", code)))

        xss_dom_sink = float(bool(
            re.search(r"\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write|dangerouslySetInnerHTML", code)
        ))
        xss_safe_guard = float(bool(
            re.search(r"\bDOMPurify\b|purify\.sanitize|sanitizeHtml|escapeHtml|\.textContent\s*=|\.innerText\s*=", code)
        ))

        redirect_unsafe = float(bool(
            re.search(r"(?:res\.redirect|location(?:\.href)?\s*=)\s*\(?\s*(?:req\.|request\.|searchParams|params\b)", code)
        ))
        redirect_allowlist_guard = float(bool(
            re.search(r"(?:ALLOWED|allowlist|whitelist|trustedOrigins|isSafeUrl|startsWith\s*\(\s*['\"]\/['\"])", code, re.IGNORECASE)
        ))

        path_unsafe = float(bool(
            re.search(r"(?:readFile(?:Sync)?|sendFile|open)\s*\([^\n)]*\+\s*[A-Za-z_$]", code)
        ))
        path_basename_guard = float(bool(
            re.search(r"(?:path\.basename|os\.path\.basename|realpath|startsWith\s*\()", code)
        ))

        ssrf_unsafe = float(bool(
            re.search(r"(?:fetch|axios|requests\.get)\s*\([^\n)]*(?:req\.body|req\.query|verify\s*=\s*False)", code, re.IGNORECASE)
        ))
        jwt_decode_unverified = float(bool(
            re.search(r"\bjwt\.decode\s*\(", code) and not re.search(r"\bjwt\.verify\s*\(", code)
        ))
        idor_unscoped = float(bool(
            re.search(r"\bfindById\s*\(\s*req\.|\bfindOne\s*\(", code)
            and not re.search(r"userId|user_id|req\.user\.id|session\.user|auth\.uid", code)
        ))

        # Shannon entropy & obfuscation signals
        shannon_entropy = 0.0
        if code:
            n = len(code)
            counts = Counter(code)
            shannon_entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())

        lines = code.splitlines() or [""]
        max_line_length = float(max(len(l) for l in lines))
        hex_escape_count = float(len(re.findall(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})", code)))
        base64_blob_count = float(len(re.findall(r"[A-Za-z0-9+/]{36,}={0,2}", code)))

        return {
            "ast_parsed": ast_parsed,
            "ast_call_count": float(ast_call_count),
            "ast_dynamic_sink_arg": ast_dynamic_sink_arg,
            "ast_safe_subprocess": ast_safe_subprocess,
            "ast_literal_eval_or_json": ast_literal_eval_or_json,
            "sql_unsafe_interp": sql_unsafe_interp,
            "sql_parameterized": sql_parameterized,
            "cmdi_shell_sink": cmdi_shell_sink,
            "cmdi_safe_exec": cmdi_safe_exec,
            "xss_dom_sink": xss_dom_sink,
            "xss_safe_guard": xss_safe_guard,
            "redirect_unsafe": redirect_unsafe,
            "redirect_allowlist_guard": redirect_allowlist_guard,
            "path_unsafe": path_unsafe,
            "path_basename_guard": path_basename_guard,
            "ssrf_unsafe": ssrf_unsafe,
            "jwt_decode_unverified": jwt_decode_unverified,
            "idor_unscoped": idor_unscoped,
            "shannon_entropy": round(shannon_entropy, 4),
            "max_line_length": max_line_length,
            "hex_escape_count": hex_escape_count,
            "base64_blob_count": base64_blob_count,
        }

    # ------------------------------------------------------------------ #
    #  HTTP features                                                      #
    # ------------------------------------------------------------------ #

    def extract_http_features(
        self,
        headers: Dict[str, str],
        status_code: int,
        body: str,
    ) -> Dict[str, float]:
        lower_headers = {k.lower(): v for k, v in headers.items()}

        present = [h for h in SECURITY_HEADERS if h in lower_headers]
        security_headers_count = float(len(present))

        critical = [
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "x-frame-options",
        ]
        missing_critical_headers = float(
            sum(1 for c in critical if c not in lower_headers)
        )

        csp_present = float("content-security-policy" in lower_headers)
        hsts_present = float("strict-transport-security" in lower_headers)

        cors_header = lower_headers.get(
            "access-control-allow-origin", ""
        )
        cors_wildcard = float(cors_header.strip() == "*")

        server_header_exposed = float("server" in lower_headers)
        powered_by_exposed = float("x-powered-by" in lower_headers)

        ct = lower_headers.get("content-type", "")
        content_type_correct = float(bool(ct))

        set_cookie = lower_headers.get("set-cookie", "")
        cookie_lower = set_cookie.lower()
        cookie_flags_secure = float(
            "secure" in cookie_lower
            and "httponly" in cookie_lower
        ) if set_cookie else 0.0

        xfo = lower_headers.get("x-frame-options", "")
        x_frame_options = float(
            xfo.upper() in ("DENY", "SAMEORIGIN") if xfo else False
        )

        error_pats = [
            r"exception", r"traceback", r"stack\s*trace",
            r"syntax\s*error", r"fatal\s*error", r"undefined\s+index",
            r"warning:", r"notice:", r"error\s+at\s+line",
        ]
        body_error_patterns = float(
            sum(1 for p in error_pats if re.search(p, body, re.IGNORECASE))
        )

        internal_ip_leaked = float(bool(INTERNAL_IP_RE.search(body)))

        stack_trace_leaked = float(bool(re.search(
            r"at\s+\S+\s+\(.*:\d+:\d+\)|File\s+\".*\",\s+line\s+\d+",
            body,
        )))

        debug_patterns = [
            r"debug\s*[:=]\s*true", r"DEBUG\s*=\s*True",
            r"FLASK_DEBUG", r"APP_DEBUG",
        ]
        debug_info_present = float(
            any(re.search(p, body, re.IGNORECASE) for p in debug_patterns)
        )

        return {
            "security_headers_count": security_headers_count,
            "missing_critical_headers": missing_critical_headers,
            "csp_present": csp_present,
            "hsts_present": hsts_present,
            "cors_wildcard": cors_wildcard,
            "server_header_exposed": server_header_exposed,
            "powered_by_exposed": powered_by_exposed,
            "content_type_correct": content_type_correct,
            "cookie_flags_secure": cookie_flags_secure,
            "x_frame_options": x_frame_options,
            "body_error_patterns": body_error_patterns,
            "internal_ip_leaked": internal_ip_leaked,
            "stack_trace_leaked": stack_trace_leaked,
            "debug_info_present": debug_info_present,
            "csp_unsafe_inline_script": float(
                bool("unsafe-inline" in lower_headers.get("content-security-policy", "").lower().split("script-src")[-1].split(";")[0])
                if "script-src" in lower_headers.get("content-security-policy", "").lower()
                else ("unsafe-inline" in lower_headers.get("content-security-policy", "").lower() and "default-src" in lower_headers.get("content-security-policy", "").lower())
            ),
            "samesite_missing": float(bool(set_cookie and "samesite" not in cookie_lower)),
        }

    # ------------------------------------------------------------------ #
    #  Config features                                                    #
    # ------------------------------------------------------------------ #

    def extract_config_features(self, config: str) -> Dict[str, float]:
        config_lower = config.lower()

        exposed_secrets_count = float(sum(
            len(re.findall(p, config, re.IGNORECASE)) for p in SECRET_PATTERNS
        ))

        weak_pw = [
            "password", "123456", "admin", "root", "default",
            "changeme", "letmein", "qwerty", "abc123",
        ]
        weak_passwords = float(sum(
            1 for w in weak_pw
            if re.search(
                rf"""(?:password|passwd|pwd)\s*[:=]\s*['"]?{re.escape(w)}""",
                config,
                re.IGNORECASE,
            )
        ))

        debug_mode = float(bool(re.search(
            r"debug\s*[:=]\s*(?:true|1|yes|on)", config, re.IGNORECASE,
        )))

        verbose_errors = float(bool(re.search(
            r"(?:verbose|detailed)[\s_-]*error", config, re.IGNORECASE,
        )) or bool(re.search(
            r"display[\s_]*errors\s*[:=]\s*(?:on|true|1|yes)",
            config, re.IGNORECASE,
        )))

        default_port_list = [
            "3306", "5432", "27017", "6379", "9200",
            "11211", "8080", "80", "443",
        ]
        default_ports = float(sum(
            1 for p in default_port_list
            if re.search(rf"port\s*[:=]\s*{p}\b", config, re.IGNORECASE)
        ))

        insecure = ["http://", "ftp://", "telnet://", "smtp://"]
        insecure_protocols = float(sum(
            1 for prot in insecure if prot in config_lower
        ))

        missing_encryption = float(bool(re.search(
            r"(?:ssl|tls|encrypt)\s*[:=]\s*(?:false|0|no|off|none|disabled)",
            config, re.IGNORECASE,
        )))

        permissive_patterns = [
            r"0\.0\.0\.0", r"\*\.\*\.\*\.\*",
            r"allow[\s_]*all", r"permit[\s_]*any",
            r"chmod\s+777", r"0o?777",
            r"access\s*[:=]\s*(?:\*|any|all|public)",
        ]
        overly_permissive = float(sum(
            1 for p in permissive_patterns
            if re.search(p, config, re.IGNORECASE)
        ))

        return {
            "exposed_secrets_count": exposed_secrets_count,
            "weak_passwords": weak_passwords,
            "debug_mode": debug_mode,
            "verbose_errors": verbose_errors,
            "default_ports": default_ports,
            "insecure_protocols": insecure_protocols,
            "missing_encryption": missing_encryption,
            "overly_permissive": overly_permissive,
        }


# ======================================================================== #
#  2.  AnomalyDetector  (simplified Isolation Forest)                       #
# ======================================================================== #

class _IsolationTree:
    """Single isolation tree used by the AnomalyDetector."""

    __slots__ = ("feature", "threshold", "left", "right", "size")

    def __init__(self):
        self.feature: Optional[str] = None
        self.threshold: float = 0.0
        self.left: Optional[_IsolationTree] = None
        self.right: Optional[_IsolationTree] = None
        self.size: int = 0

    # -- helpers -------------------------------------------------------- #

    @staticmethod
    def _c(n: int) -> float:
        """Average path length of unsuccessful search in BST."""
        if n <= 1:
            return 0.0
        h = math.log(n - 1) + 0.5772156649  # Euler-Mascheroni
        return 2.0 * h - 2.0 * (n - 1) / n

    # -- build ---------------------------------------------------------- #

    @classmethod
    def build(
        cls,
        data: List[Dict[str, float]],
        features: List[str],
        depth: int = 0,
        max_depth: int = 12,
        rng: Optional[random.Random] = None,
    ) -> "_IsolationTree":
        rng = rng or random.Random()
        node = cls()
        node.size = len(data)

        if len(data) <= 1 or depth >= max_depth:
            return node

        feat = rng.choice(features)
        vals = [d.get(feat, 0.0) for d in data]
        lo, hi = min(vals), max(vals)
        if lo == hi:
            return node

        threshold = rng.uniform(lo, hi)
        left_data = [d for d in data if d.get(feat, 0.0) < threshold]
        right_data = [d for d in data if d.get(feat, 0.0) >= threshold]

        if not left_data or not right_data:
            return node

        node.feature = feat
        node.threshold = threshold
        node.left = cls.build(left_data, features, depth + 1, max_depth, rng)
        node.right = cls.build(right_data, features, depth + 1, max_depth, rng)
        return node

    # -- path length ---------------------------------------------------- #

    def path_length(self, point: Dict[str, float], depth: int = 0) -> float:
        if self.feature is None:
            return float(depth) + self._c(self.size)
        val = point.get(self.feature, 0.0)
        if val < self.threshold:
            return self.left.path_length(point, depth + 1)  # type: ignore[union-attr]
        return self.right.path_length(point, depth + 1)  # type: ignore[union-attr]


class AnomalyDetector:
    """Simplified Isolation Forest for anomaly detection."""

    # Below this many clean samples the heuristic score is more reliable
    MIN_TRAINING_SAMPLES = 50
    MAX_BUFFER = 5000

    def __init__(
        self,
        n_trees: int = 100,
        sample_size: int = 256,
        contamination: float = 0.1,
        seed: int = 42,
    ):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.contamination = contamination
        self._rng = random.Random(seed)
        self._trees: List[_IsolationTree] = []
        self._features: List[str] = []
        self._n_samples: int = 0
        self._threshold: float = 0.5
        self._trained: bool = False
        self._data_buffer: List[Dict[str, float]] = []
        self._sk_forest: Any = None

    # ------------------------------------------------------------------ #

    def train(self, feature_vectors: List[Dict[str, float]]) -> None:
        if not feature_vectors:
            logger.warning("AnomalyDetector.train called with empty data")
            return

        self._features = sorted(feature_vectors[0].keys())
        self._n_samples = len(feature_vectors)
        self._trees = []
        self._sk_forest = None

        if _SkIsolationForest is not None and np is not None and len(feature_vectors) >= 10:
            try:
                matrix = np.array(
                    [[float(d.get(f, 0.0)) for f in self._features] for d in feature_vectors],
                    dtype=float,
                )
                contam = min(max(float(self.contamination), 0.01), 0.45)
                forest = _SkIsolationForest(
                    n_estimators=self.n_trees,
                    contamination=contam,
                    random_state=42,
                )
                forest.fit(matrix)
                self._sk_forest = forest
                self._threshold = 0.5
                self._trained = True
                self._data_buffer = list(feature_vectors)
                logger.info(
                    "AnomalyDetector (sklearn IsolationForest) trained on %d samples",
                    len(feature_vectors),
                )
                return
            except Exception as exc:
                logger.debug("sklearn IsolationForest fallback: %s", exc)

        max_depth = int(math.ceil(math.log2(max(self.sample_size, 2))))

        for _ in range(self.n_trees):
            if len(feature_vectors) > self.sample_size:
                sample = self._rng.sample(feature_vectors, self.sample_size)
            else:
                sample = list(feature_vectors)
            tree = _IsolationTree.build(
                sample, self._features, max_depth=max_depth, rng=self._rng,
            )
            self._trees.append(tree)

        # Determine threshold from training scores
        scores = [self._anomaly_score(fv) for fv in feature_vectors]
        scores.sort(reverse=True)
        idx = max(0, int(self.contamination * len(scores)) - 1)
        self._threshold = scores[idx] if scores else 0.5
        self._trained = True
        self._data_buffer = list(feature_vectors)
        logger.info(
            "AnomalyDetector trained on %d samples, threshold=%.4f",
            len(feature_vectors), self._threshold,
        )

    def _anomaly_score(self, features: Dict[str, float]) -> float:
        if self._sk_forest is not None and np is not None:
            vec = np.array([[float(features.get(f, 0.0)) for f in self._features]], dtype=float)
            # decision_function < 0 => outlier; map 0.0 -> 0.5 smoothly into [0, 1]
            df = float(self._sk_forest.decision_function(vec)[0])
            return max(0.0, min(1.0, 1.0 / (1.0 + math.exp(5.0 * df))))
        if not self._trees:
            return 0.0
        avg_path = statistics.mean(
            t.path_length(features) for t in self._trees
        )
        c = _IsolationTree._c(self._n_samples) if self._n_samples > 1 else 1.0
        if c == 0:
            return 0.5
        return 2.0 ** (-avg_path / c)

    def predict(self, features: Dict[str, float]) -> Tuple[bool, float]:
        if not self._trained:
            # Heuristic fallback before training
            risk = self._heuristic_score(features)
            return risk > 0.5, risk

        score = self._anomaly_score(features)
        return score >= self._threshold, score

    @staticmethod
    def _heuristic_score(features: Dict[str, float]) -> float:
        risk = 0.0
        risk += min(features.get("dangerous_function_count", 0) * 0.15, 0.4)
        risk += min(features.get("hardcoded_secrets_count", 0) * 0.2, 0.3)
        risk += features.get("eval_usage", 0) * 0.15
        risk += features.get("exec_usage", 0) * 0.15
        risk += features.get("innerHTML_usage", 0) * 0.1
        risk += min(features.get("missing_critical_headers", 0) * 0.1, 0.3)
        risk += features.get("debug_mode", 0) * 0.1
        risk += min(features.get("overly_permissive", 0) * 0.1, 0.3)
        risk -= features.get("sanitization_present", 0) * 0.1
        risk -= features.get("auth_check_present", 0) * 0.1
        return max(0.0, min(1.0, risk))

    def update(self, features: Dict[str, float], is_vulnerable: bool) -> None:
        # "Anomaly" means unlike normal code, so only clean samples are normal
        if is_vulnerable:
            return
        self._data_buffer.append(features)
        del self._data_buffer[:-self.MAX_BUFFER]
        due = (
            len(self._data_buffer) >= self._n_samples * 1.5
            if self._trained
            else len(self._data_buffer) >= self.MIN_TRAINING_SAMPLES
        )
        if due:
            logger.info("AnomalyDetector auto-retraining with %d samples",
                        len(self._data_buffer))
            self.train(self._data_buffer)

    def save_model(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        state = {
            "n_trees": self.n_trees,
            "sample_size": self.sample_size,
            "contamination": self.contamination,
            "trees": self._trees,
            "features": self._features,
            "n_samples": self._n_samples,
            "threshold": self._threshold,
            "trained": self._trained,
            "data_buffer": self._data_buffer,
            "sk_forest": self._sk_forest,
        }
        with open(path, "wb") as fh:
            pickle.dump(state, fh)
        logger.info("AnomalyDetector model saved to %s", path)

    def load_model(self, path: str) -> None:
        with open(path, "rb") as fh:
            state = pickle.load(fh)  # noqa: S301
        self.n_trees = state["n_trees"]
        self.sample_size = state["sample_size"]
        self.contamination = state["contamination"]
        self._trees = state["trees"]
        self._features = state["features"]
        self._n_samples = state["n_samples"]
        self._threshold = state["threshold"]
        self._trained = state["trained"]
        self._data_buffer = state.get("data_buffer", [])
        self._sk_forest = state.get("sk_forest")
        logger.info("AnomalyDetector model loaded from %s", path)


# ======================================================================== #
#  3.  VulnClassifier  (LightGBM / XGBoost / CatBoost + Naive Bayes)        #
# ======================================================================== #

class VulnClassifier:
    """Multi-class vulnerability type classifier powered by GBDT (LightGBM/XGBoost/CatBoost)
    with Gaussian Naive Bayes & heuristic fallback."""

    def __init__(self, smoothing: float = 1e-9):
        self.smoothing = smoothing
        self._classes: List[str] = []
        self._class_prior: Dict[str, float] = {}
        self._class_count: Dict[str, int] = defaultdict(int)
        self._feature_stats: Dict[str, Dict[str, Tuple[float, float]]] = {}
        # feature_stats[class_label][feature_name] = (mean, variance)
        self._features: List[str] = []
        self._trained: bool = False
        self._data_buffer: List[Tuple[Dict[str, float], str]] = []
        self._gbdt_model: Any = None
        self._backend: str = "heuristic"

    # ------------------------------------------------------------------ #

    def train(
        self,
        features_list: List[Dict[str, float]],
        labels: List[str],
    ) -> None:
        if not features_list or not labels:
            logger.warning("VulnClassifier.train called with empty data")
            return

        self._features = sorted(features_list[0].keys())
        self._classes = sorted(set(labels))
        n = len(labels)
        self._gbdt_model = None
        self._backend = "naive_bayes"

        # Prefer GBDT (LightGBM -> XGBoost -> CatBoost) when enough samples & multiple classes exist
        if np is not None and len(self._classes) >= 2 and n >= 20:
            X = np.array(
                [[float(d.get(f, 0.0)) for f in self._features] for d in features_list],
                dtype=float,
            )
            cls_to_idx = {c: i for i, c in enumerate(self._classes)}
            y = np.array([cls_to_idx[lbl] for lbl in labels], dtype=int)
            min_child = max(2, min(15, n // 6))
            for name, builder in (
                ("lightgbm", lambda: lgb.LGBMClassifier(n_estimators=60, max_depth=4, num_leaves=15, min_child_samples=min_child, learning_rate=0.08, verbose=-1, random_state=42) if lgb else None),
                ("xgboost", lambda: xgb.XGBClassifier(n_estimators=60, max_depth=4, learning_rate=0.08, eval_metric="mlogloss", random_state=42) if xgb else None),
                ("catboost", lambda: CatBoostClassifier(iterations=80, depth=4, learning_rate=0.08, verbose=0, random_seed=42) if CatBoostClassifier else None),
            ):
                clf = builder()
                if clf is None:
                    continue
                try:
                    clf.fit(X, y)
                    self._gbdt_model = clf
                    self._backend = name
                    break
                except Exception as exc:
                    logger.debug("GBDT %s train skipped: %s", name, exc)

        # Also maintain Gaussian Naive Bayes stats cleanly as secondary / single-class backup
        class_data: Dict[str, List[Dict[str, float]]] = defaultdict(list)
        for fv, lbl in zip(features_list, labels):
            class_data[lbl].append(fv)
            self._class_count[lbl] += 1

        self._class_prior = {c: len(class_data[c]) / n for c in self._classes}

        self._feature_stats = {}
        for cls in self._classes:
            self._feature_stats[cls] = {}
            for feat in self._features:
                vals = [d.get(feat, 0.0) for d in class_data[cls]]
                mean = statistics.mean(vals) if vals else 0.0
                var = statistics.variance(vals) if len(vals) > 1 else self.smoothing
                self._feature_stats[cls][feat] = (mean, max(var, self.smoothing))

        self._trained = True
        self._data_buffer = list(zip(features_list, labels))
        logger.info(
            "VulnClassifier (%s) trained on %d samples, %d classes",
            self._backend, n, len(self._classes),
        )

    # ------------------------------------------------------------------ #

    @staticmethod
    def _log_gaussian_pdf(x: float, mean: float, var: float) -> float:
        """Log of Gaussian probability density."""
        if var <= 0:
            var = 1e-9
        return -0.5 * math.log(2.0 * math.pi * var) - ((x - mean) ** 2) / (
            2.0 * var
        )

    def _log_likelihood(
        self, features: Dict[str, float], cls: str,
    ) -> float:
        total = math.log(max(self._class_prior.get(cls, 1e-9), 1e-9))
        stats = self._feature_stats.get(cls, {})
        for feat in self._features:
            x = features.get(feat, 0.0)
            mean, var = stats.get(feat, (0.0, self.smoothing))
            total += self._log_gaussian_pdf(x, mean, var)
        return total

    def predict(
        self, features: Dict[str, float],
    ) -> List[Tuple[str, float]]:
        if not self._trained:
            return self._heuristic_predict(features)

        if self._gbdt_model is not None and np is not None:
            try:
                vec = np.array([[float(features.get(f, 0.0)) for f in self._features]], dtype=float)
                probs = self._gbdt_model.predict_proba(vec)[0]
                results = [(cls, float(prob)) for cls, prob in zip(self._classes, probs)]
                results.sort(key=lambda x: x[1], reverse=True)
                return results
            except Exception as exc:
                logger.debug("GBDT predict fallback to NB: %s", exc)

        log_probs: Dict[str, float] = {}
        for cls in self._classes:
            log_probs[cls] = self._log_likelihood(features, cls)

        # Convert log probs to normalised probabilities via log-sum-exp
        max_lp = max(log_probs.values())
        exp_sum = sum(math.exp(lp - max_lp) for lp in log_probs.values())
        log_norm = max_lp + math.log(exp_sum) if exp_sum > 0 else max_lp

        results = []
        for cls in self._classes:
            prob = math.exp(log_probs[cls] - log_norm)
            results.append((cls, prob))

        results.sort(key=lambda x: x[1], reverse=True)
        return results

    @staticmethod
    def _heuristic_predict(
        features: Dict[str, float],
    ) -> List[Tuple[str, float]]:
        """Rule-based fallback when no trained model is available."""
        scores: Dict[str, float] = defaultdict(float)

        if features.get("eval_usage", 0) or features.get("innerHTML_usage", 0):
            scores["XSS"] += 0.4
        if features.get("user_input_sinks", 0):
            scores["XSS"] += 0.3

        if features.get("sql_query_count", 0):
            scores["SQL_INJECTION"] += 0.5
        if features.get("input_handling_count", 0) and features.get("sql_query_count", 0):
            scores["SQL_INJECTION"] += 0.2

        if features.get("hardcoded_secrets_count", 0):
            scores["HARDCODED_SECRET"] += 0.6

        if features.get("dangerous_function_count", 0):
            scores["COMMAND_INJECTION"] += 0.3
        if features.get("exec_usage", 0):
            scores["COMMAND_INJECTION"] += 0.3

        if features.get("missing_critical_headers", 0):
            scores["MISSING_SECURITY_HEADERS"] += 0.4

        if features.get("cors_wildcard", 0):
            scores["CORS_MISCONFIGURATION"] += 0.5

        if features.get("debug_mode", 0):
            scores["DEBUG_ENABLED"] += 0.5

        if features.get("overly_permissive", 0):
            scores["OVERLY_PERMISSIVE"] += 0.4

        if features.get("crypto_usage_weak", 0):
            scores["WEAK_CRYPTO"] += 0.5

        if features.get("insecure_protocols", 0):
            scores["INSECURE_PROTOCOL"] += 0.5

        if not features.get("auth_check_present", 0):
            scores["MISSING_AUTH"] += 0.2

        if not scores:
            scores["UNKNOWN"] = 0.1

        total = sum(scores.values()) or 1.0
        results = [(k, v / total) for k, v in scores.items()]
        results.sort(key=lambda x: x[1], reverse=True)
        return results

    def update(self, features: Dict[str, float], actual_label: str) -> None:
        self._data_buffer.append((features, actual_label))
        if len(self._data_buffer) >= 50 and not self._trained:
            fvs, lbls = zip(*self._data_buffer)
            self.train(list(fvs), list(lbls))

    def save_model(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        state = {
            "classes": self._classes,
            "class_prior": dict(self._class_prior),
            "class_count": dict(self._class_count),
            "feature_stats": {
                c: {f: (m, v) for f, (m, v) in fs.items()}
                for c, fs in self._feature_stats.items()
            },
            "features": self._features,
            "trained": self._trained,
            "data_buffer": self._data_buffer,
            "gbdt_model": self._gbdt_model,
            "backend": self._backend,
        }
        with open(path, "wb") as fh:
            pickle.dump(state, fh)
        logger.info("VulnClassifier model saved to %s", path)

    def load_model(self, path: str) -> None:
        with open(path, "rb") as fh:
            state = pickle.load(fh)  # noqa: S301
        self._classes = state["classes"]
        self._class_prior = state["class_prior"]
        self._class_count = defaultdict(int, state["class_count"])
        self._feature_stats = state["feature_stats"]
        self._features = state["features"]
        self._trained = state["trained"]
        self._data_buffer = state.get("data_buffer", [])
        self._gbdt_model = state.get("gbdt_model")
        self._backend = state.get("backend", "naive_bayes" if self._trained else "heuristic")
        logger.info("VulnClassifier model loaded from %s", path)


# ======================================================================== #
#  4.  SeverityPredictor                                                    #
# ======================================================================== #

class SeverityPredictor:
    """Predicts vulnerability severity (CRITICAL / HIGH / MEDIUM / LOW / INFO)
    using a weighted-score model with optional learned adjustments."""

    SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    # Base weights for severity-contributing features
    _WEIGHT_MAP: Dict[str, float] = {
        "dangerous_function_count": 0.12,
        "eval_usage": 0.14,
        "exec_usage": 0.14,
        "innerHTML_usage": 0.10,
        "hardcoded_secrets_count": 0.15,
        "sql_query_count": 0.10,
        "user_input_sinks": 0.08,
        "missing_critical_headers": 0.06,
        "cors_wildcard": 0.08,
        "debug_mode": 0.07,
        "overly_permissive": 0.09,
        "crypto_usage_weak": 0.08,
        "insecure_protocols": 0.07,
        "exposed_secrets_count": 0.14,
        "weak_passwords": 0.12,
        "missing_encryption": 0.10,
        "stack_trace_leaked": 0.06,
        "internal_ip_leaked": 0.05,
        "body_error_patterns": 0.04,
        "debug_info_present": 0.05,
        "verbose_errors": 0.05,
    }

    # Protective features reduce severity
    _PROTECTIVE_MAP: Dict[str, float] = {
        "auth_check_present": -0.08,
        "sanitization_present": -0.10,
        "encryption_used": -0.07,
        "error_handling_coverage": -0.06,
        "crypto_usage_strong": -0.05,
        "csp_present": -0.04,
        "hsts_present": -0.04,
        "cookie_flags_secure": -0.04,
        "x_frame_options": -0.03,
    }

    def __init__(self):
        self._weights: Dict[str, float] = dict(self._WEIGHT_MAP)
        self._protective: Dict[str, float] = dict(self._PROTECTIVE_MAP)
        self._learned_adjustments: Dict[str, float] = {}
        self._n_predictions: int = 0

    # ------------------------------------------------------------------ #

    def predict(
        self, features: Dict[str, float],
    ) -> Tuple[str, float]:
        raw_score = 0.0

        for feat, weight in self._weights.items():
            val = features.get(feat, 0.0)
            adj = self._learned_adjustments.get(feat, 0.0)
            raw_score += val * (weight + adj)

        for feat, weight in self._protective.items():
            val = features.get(feat, 0.0)
            raw_score += val * weight

        # Clamp to [0, 1]
        score = max(0.0, min(1.0, raw_score))

        if score >= 0.8:
            severity = "CRITICAL"
        elif score >= 0.6:
            severity = "HIGH"
        elif score >= 0.4:
            severity = "MEDIUM"
        elif score >= 0.2:
            severity = "LOW"
        else:
            severity = "INFO"

        # Confidence is higher when score is far from bucket boundaries
        boundaries = [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]
        min_dist = min(abs(score - b) for b in boundaries)
        confidence = 0.5 + min_dist * 2.5  # range ≈ [0.5, 1.0]
        confidence = min(1.0, confidence)

        self._n_predictions += 1
        return severity, confidence

    # ------------------------------------------------------------------ #

    def learn(
        self, features: Dict[str, float], actual_severity: str,
        learning_rate: float = 0.01,
    ) -> None:
        """Online gradient step toward the actual severity bucket."""
        target_scores = {
            "CRITICAL": 0.9, "HIGH": 0.7, "MEDIUM": 0.5,
            "LOW": 0.3, "INFO": 0.1,
        }
        target = target_scores.get(actual_severity.upper(), 0.5)

        # Current predicted score
        raw_score = 0.0
        for feat, weight in self._weights.items():
            val = features.get(feat, 0.0)
            adj = self._learned_adjustments.get(feat, 0.0)
            raw_score += val * (weight + adj)
        for feat, weight in self._protective.items():
            val = features.get(feat, 0.0)
            raw_score += val * weight
        score = max(0.0, min(1.0, raw_score))

        error = target - score
        for feat in self._weights:
            val = features.get(feat, 0.0)
            if val != 0.0:
                self._learned_adjustments[feat] = (
                    self._learned_adjustments.get(feat, 0.0)
                    + learning_rate * error * val
                )

    def save_model(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        state = {
            "weights": self._weights,
            "protective": self._protective,
            "learned_adjustments": self._learned_adjustments,
            "n_predictions": self._n_predictions,
        }
        with open(path, "wb") as fh:
            pickle.dump(state, fh)
        logger.info("SeverityPredictor model saved to %s", path)

    def load_model(self, path: str) -> None:
        with open(path, "rb") as fh:
            state = pickle.load(fh)  # noqa: S301
        self._weights = state["weights"]
        self._protective = state["protective"]
        self._learned_adjustments = state["learned_adjustments"]
        self._n_predictions = state["n_predictions"]
        logger.info("SeverityPredictor model loaded from %s", path)


# ======================================================================== #
#  5.  VulnMLEngine  (orchestrator)                                         #
# ======================================================================== #

class VulnMLEngine:
    """Top-level orchestrator combining feature extraction, anomaly
    detection, vulnerability classification, and severity prediction."""

    def __init__(self, model_dir: str = "models"):
        self.model_dir = model_dir
        os.makedirs(model_dir, exist_ok=True)

        self.extractor = FeatureExtractor()
        self.anomaly_detector = AnomalyDetector()
        self.classifier = VulnClassifier()
        self.severity_predictor = SeverityPredictor()

        self._scan_count: int = 0
        self._vuln_count: int = 0
        self._last_trained: Optional[float] = None
        self._training_samples: int = 0
        self._novel_patterns: List[Dict[str, Any]] = []
        self._hybrid_meta: Any = None
        self._hybrid_meta_loaded: bool = False

        # Attempt to load existing models
        self._try_load_models()

    def _get_hybrid_meta(self):
        if not self._hybrid_meta_loaded:
            self._hybrid_meta_loaded = True
            try:
                from .hybrid_meta import HybridMetaClassifier

                hm = HybridMetaClassifier()
                if hm.is_available:
                    self._hybrid_meta = hm
            except Exception as exc:
                logger.debug("HybridMetaClassifier unavailable: %s", exc)
        return self._hybrid_meta

    # ------------------------------------------------------------------ #
    #  Model persistence helpers                                          #
    # ------------------------------------------------------------------ #

    def _model_path(self, name: str) -> str:
        return os.path.join(self.model_dir, f"{name}.pkl")

    def _try_load_models(self) -> None:
        for name, model in [
            ("anomaly", self.anomaly_detector),
            ("classifier", self.classifier),
            ("severity", self.severity_predictor),
        ]:
            path = self._model_path(name)
            if os.path.exists(path):
                try:
                    model.load_model(path)
                    logger.info("Loaded model %s from %s", name, path)
                except Exception as exc:
                    logger.warning("Could not load %s: %s", name, exc)

    def _save_models(self) -> None:
        for name, model in [
            ("anomaly", self.anomaly_detector),
            ("classifier", self.classifier),
            ("severity", self.severity_predictor),
        ]:
            try:
                model.save_model(self._model_path(name))
            except Exception as exc:
                logger.warning("Could not save %s: %s", name, exc)

    # ------------------------------------------------------------------ #
    #  Main analysis entry point                                          #
    # ------------------------------------------------------------------ #

    def analyze(
        self,
        code: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        status_code: int = 200,
        body: Optional[str] = None,
        config: Optional[str] = None,
        rule_findings: Optional[List[Dict[str, Any]]] = None,
        opengrep_findings: Optional[List[Dict[str, Any]]] = None,
        use_transformer: bool = False,
    ) -> Dict[str, Any]:
        """Analyse one or more inputs and return a comprehensive result dict."""
        all_features: Dict[str, float] = {}
        feature_sources: Dict[str, Dict[str, float]] = {}

        if code is not None:
            cf = self.extractor.extract_code_features(code)
            all_features.update(cf)
            feature_sources["code"] = cf

        if headers is not None:
            hf = self.extractor.extract_http_features(
                headers, status_code, body or "",
            )
            all_features.update(hf)
            feature_sources["http"] = hf

        if config is not None:
            gf = self.extractor.extract_config_features(config)
            all_features.update(gf)
            feature_sources["config"] = gf

        if not all_features:
            return {
                "anomalies": [],
                "predicted_vulns": [],
                "severity": "INFO",
                "confidence": 0.0,
                "novel_patterns": [],
                "features": {},
                "feature_sources": {},
                "meta_result": {},
                "risk_probability": 0.0,
                "ml_backend": self.classifier._backend,
            }

        # Anomaly detection
        is_anomaly, anomaly_score = self.anomaly_detector.predict(all_features)

        # Vulnerability classification
        predicted_vulns = self.classifier.predict(all_features)

        # Severity
        severity, confidence = self.severity_predictor.predict(all_features)

        # Detect novel patterns — features whose value is notably unusual
        novel = self._detect_novel_patterns(all_features, anomaly_score)

        # Hybrid Stacking Meta-Classifier (LightGBM + XGBoost + CatBoost + FT-Transformer)
        meta_result: Dict[str, Any] = {}
        hm = self._get_hybrid_meta()
        if hm is not None:
            try:
                meta_result = hm.classify(
                    code=code,
                    headers=headers,
                    config=config,
                    rule_findings=rule_findings,
                    opengrep_findings=opengrep_findings,
                    use_transformer=use_transformer,
                )
            except Exception as exc:
                logger.debug("HybridMetaClassifier classify skipped: %s", exc)

        # Build anomaly list
        anomalies: List[Dict[str, Any]] = []
        if is_anomaly:
            anomalies.append({
                "type": "isolation_forest_anomaly",
                "score": round(anomaly_score, 4),
                "description": (
                    "Feature vector deviates significantly from baseline"
                ),
            })

        # Add feature-specific anomalies
        anomalies.extend(self._feature_anomalies(all_features))

        self._scan_count += 1

        meta_backend = (
            f"hybrid_{meta_result.get('track')}({','.join(meta_result.get('active_models', []))})"
            if meta_result.get("available")
            else self.classifier._backend
        )

        return {
            "anomalies": anomalies,
            "predicted_vulns": [
                {"type": vt, "probability": round(p, 4)}
                for vt, p in predicted_vulns[:5]
            ],
            "severity": severity,
            "confidence": round(confidence, 4),
            "novel_patterns": novel,
            "features": {k: round(v, 4) for k, v in all_features.items()},
            "feature_sources": {
                src: {k: round(v, 4) for k, v in fs.items()}
                for src, fs in feature_sources.items()
            },
            "anomaly_score": round(anomaly_score, 4),
            "is_anomaly": is_anomaly,
            "risk_probability": round(float(meta_result.get("vulnerability_probability", anomaly_score)), 4),
            "ml_backend": meta_backend,
            "meta_result": {k: v for k, v in meta_result.items() if k != "features"} if meta_result else {},
        }

    # ------------------------------------------------------------------ #
    #  Novel pattern detection                                            #
    # ------------------------------------------------------------------ #

    def _detect_novel_patterns(
        self, features: Dict[str, float], anomaly_score: float,
    ) -> List[Dict[str, Any]]:
        novel: List[Dict[str, Any]] = []

        if anomaly_score < 0.6:
            return novel

        # Identify features that contribute most to the anomaly
        high_risk_feats = {
            "eval_usage", "exec_usage", "innerHTML_usage",
            "hardcoded_secrets_count", "dangerous_function_count",
            "cors_wildcard", "debug_mode", "overly_permissive",
            "insecure_protocols", "crypto_usage_weak",
            "missing_critical_headers", "exposed_secrets_count",
        }

        for feat in high_risk_feats:
            val = features.get(feat, 0.0)
            if val > 0:
                pattern_id = hashlib.md5(
                    f"{feat}:{val}".encode()
                ).hexdigest()[:12]
                novel.append({
                    "id": pattern_id,
                    "feature": feat,
                    "value": val,
                    "description": (
                        f"Unusual value for {feat} ({val}) "
                        f"detected with anomaly score {anomaly_score:.3f}"
                    ),
                })

        return novel

    # ------------------------------------------------------------------ #
    #  Feature-level anomalies                                            #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _feature_anomalies(
        features: Dict[str, float],
    ) -> List[Dict[str, Any]]:
        anomalies: List[Dict[str, Any]] = []

        checks: List[Tuple[str, str, str, float]] = [
            ("eval_usage", "eval() usage detected", "HIGH", 1.0),
            ("exec_usage", "exec() usage detected", "HIGH", 1.0),
            ("innerHTML_usage", "innerHTML assignment detected", "MEDIUM", 1.0),
            (
                "hardcoded_secrets_count",
                "Hardcoded secrets detected",
                "CRITICAL",
                1.0,
            ),
            (
                "cors_wildcard",
                "CORS wildcard (*) detected",
                "MEDIUM",
                1.0,
            ),
            ("debug_mode", "Debug mode enabled", "MEDIUM", 1.0),
            (
                "stack_trace_leaked",
                "Stack trace leaked in response",
                "MEDIUM",
                1.0,
            ),
            (
                "internal_ip_leaked",
                "Internal IP address leaked",
                "LOW",
                1.0,
            ),
        ]

        for feat, desc, sev, thresh in checks:
            val = features.get(feat, 0.0)
            if val >= thresh:
                anomalies.append({
                    "type": f"feature_anomaly_{feat}",
                    "feature": feat,
                    "value": val,
                    "severity": sev,
                    "description": desc,
                })

        return anomalies

    # ------------------------------------------------------------------ #
    #  Learning from scan results                                         #
    # ------------------------------------------------------------------ #

    def learn_from_scan(self, scan_result: Dict[str, Any]) -> None:
        """Ingest a scan result for online learning.

        Expected *scan_result* keys:
        - ``features`` (dict): pre-extracted features **or**
        - ``code`` / ``headers`` / ``config``: raw inputs to extract from.
        - ``vulnerabilities`` (list[dict]): each with ``type`` and ``severity``.
        - ``is_vulnerable`` (bool, optional)
        """
        # Extract features if not provided
        features = scan_result.get("features")
        if not features:
            features = {}
            if "code" in scan_result:
                features.update(
                    self.extractor.extract_code_features(scan_result["code"])
                )
            if "headers" in scan_result:
                features.update(
                    self.extractor.extract_http_features(
                        scan_result["headers"],
                        scan_result.get("status_code", 200),
                        scan_result.get("body", ""),
                    )
                )
            if "config" in scan_result:
                features.update(
                    self.extractor.extract_config_features(scan_result["config"])
                )

        if not features:
            return

        is_vulnerable = scan_result.get("is_vulnerable", False)
        vulns = scan_result.get("vulnerabilities", [])
        if vulns:
            is_vulnerable = True

        # Update anomaly detector
        self.anomaly_detector.update(features, is_vulnerable)

        # Update classifier
        for vuln in vulns:
            vtype = vuln.get("type", "UNKNOWN")
            self.classifier.update(features, vtype)
            severity = vuln.get("severity", "MEDIUM")
            self.severity_predictor.learn(features, severity)

        self._vuln_count += len(vulns)
        self._training_samples += 1

        # Periodic save
        if self._training_samples % 100 == 0:
            self._save_models()

    # ------------------------------------------------------------------ #
    #  Statistics                                                          #
    # ------------------------------------------------------------------ #

    def get_model_stats(self) -> Dict[str, Any]:
        return {
            "scan_count": self._scan_count,
            "vuln_count": self._vuln_count,
            "training_samples": self._training_samples,
            "last_trained": self._last_trained,
            "available_backends": available_ml_backends(),
            "anomaly_detector": {
                "trained": self.anomaly_detector._trained,
                "backend": "sklearn_isolation_forest" if self.anomaly_detector._sk_forest is not None else "builtin_isolation_forest",
                "n_trees": self.anomaly_detector.n_trees,
                "threshold": round(self.anomaly_detector._threshold, 4),
                "buffer_size": len(self.anomaly_detector._data_buffer),
            },
            "classifier": {
                "trained": self.classifier._trained,
                "backend": self.classifier._backend,
                "classes": self.classifier._classes,
                "buffer_size": len(self.classifier._data_buffer),
            },
            "hybrid_meta": {
                "available": bool(self._get_hybrid_meta() and self._get_hybrid_meta().is_available),
                "tabular_models": self._hybrid_meta.tabular.active_models if (self._hybrid_meta and self._hybrid_meta.tabular) else [],
                "full_hybrid_models": self._hybrid_meta.full_hybrid.active_models if (self._hybrid_meta and self._hybrid_meta.full_hybrid) else [],
            },
            "severity_predictor": {
                "n_predictions": self.severity_predictor._n_predictions,
                "learned_adjustments": len(
                    self.severity_predictor._learned_adjustments
                ),
            },
            "models_dir": self.model_dir,
            "models_on_disk": [
                f
                for f in os.listdir(self.model_dir)
                if f.endswith(".pkl")
            ]
            if os.path.isdir(self.model_dir)
            else [],
        }

    # ------------------------------------------------------------------ #
    #  Retrain                                                             #
    # ------------------------------------------------------------------ #

    def retrain(self) -> Dict[str, Any]:
        """Force a full retrain of all models from buffered data."""
        t0 = time.time()
        results: Dict[str, Any] = {}

        # Retrain anomaly detector
        buf = self.anomaly_detector._data_buffer
        if len(buf) >= AnomalyDetector.MIN_TRAINING_SAMPLES:
            self.anomaly_detector.train(buf)
            results["anomaly_detector"] = {
                "samples": len(buf),
                "status": "retrained",
            }
        else:
            results["anomaly_detector"] = {"status": "not_enough_clean_samples"}

        # Retrain classifier
        cbuf = self.classifier._data_buffer
        if cbuf:
            fvs, lbls = zip(*cbuf)
            self.classifier.train(list(fvs), list(lbls))
            results["classifier"] = {
                "samples": len(cbuf),
                "classes": self.classifier._classes,
                "status": "retrained",
            }
        else:
            results["classifier"] = {"status": "no_data"}

        results["severity_predictor"] = {"status": "online_learning_only"}

        elapsed = time.time() - t0
        self._last_trained = time.time()
        results["elapsed_seconds"] = round(elapsed, 3)

        self._save_models()
        logger.info("Full retrain completed in %.3fs", elapsed)
        return results
