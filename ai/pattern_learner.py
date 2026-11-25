"""
VibeSecurity - Adaptive Pattern Learning System

Watches scan results, extracts new vulnerability patterns, and automatically
creates new detection rules. Learns from confirmed findings and false positives
to continuously improve detection accuracy.
"""

import re
import json
import os
import logging
import sqlite3
import hashlib
import math
import time
from datetime import datetime, timedelta, timezone
from collections import Counter, defaultdict


def _utcnow() -> datetime:
    """Naive UTC, matching the timestamps already stored in the database."""
    return datetime.now(timezone.utc).replace(tzinfo=None)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Pre-seeded vulnerability patterns
# ---------------------------------------------------------------------------

SEED_PATTERNS = [
    # ---- SQL Injection (CWE-89) ----
    {
        "name": "string_format_sql",
        "regex": r"""(?:execute|cursor\.execute|db\.execute|query)\s*\(\s*(?:f['\"]|['\"].*%s|['\"].*\.format\s*\()""",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "description": "SQL query built with string formatting or f-strings",
        "cwe_id": "CWE-89",
    },
    {
        "name": "string_concat_sql",
        "regex": r"""(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\s+.*?\+\s*(?:request\.|user_input|params|args|data\[)""",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "description": "SQL query built with string concatenation from user input",
        "cwe_id": "CWE-89",
    },
    {
        "name": "raw_sql_percent_format",
        "regex": r"""(?:execute|raw|query)\s*\(\s*['\"](?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*%\(?s\)?[^'\"]*['\"]""",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "description": "Raw SQL with percent-style string formatting",
        "cwe_id": "CWE-89",
    },
    {
        "name": "django_raw_sql",
        "regex": r"""\.raw\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format)""",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "description": "Django ORM raw() with unsanitized input",
        "cwe_id": "CWE-89",
    },
    {
        "name": "sqlalchemy_text_injection",
        "regex": r"""text\s*\(\s*(?:f['\"]|['\"].*%s|['\"].*\.format\s*\()""",
        "vuln_type": "sql_injection",
        "severity": "critical",
        "description": "SQLAlchemy text() with interpolated values",
        "cwe_id": "CWE-89",
    },
    # ---- Cross-Site Scripting / XSS (CWE-79) ----
    {
        "name": "innerHTML_assignment",
        "regex": r"""\.innerHTML\s*=\s*(?!['\"]\s*['\"]\s*;)""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "Direct innerHTML assignment (potential DOM XSS)",
        "cwe_id": "CWE-79",
    },
    {
        "name": "document_write",
        "regex": r"""document\.write(?:ln)?\s*\(""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "document.write usage enables DOM XSS",
        "cwe_id": "CWE-79",
    },
    {
        "name": "jinja_unescaped",
        "regex": r"""\{\{.*\|\s*safe\s*\}\}""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "Jinja2 template with |safe filter disables auto-escaping",
        "cwe_id": "CWE-79",
    },
    {
        "name": "flask_markup",
        "regex": r"""Markup\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format)""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "Flask Markup() with unsanitized interpolation",
        "cwe_id": "CWE-79",
    },
    {
        "name": "react_dangerously_set",
        "regex": r"""dangerouslySetInnerHTML\s*=\s*\{""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "React dangerouslySetInnerHTML usage",
        "cwe_id": "CWE-79",
    },
    {
        "name": "v_html_directive",
        "regex": r"""v-html\s*=\s*['\"]""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "Vue.js v-html renders raw HTML",
        "cwe_id": "CWE-79",
    },
    {
        "name": "jquery_html_injection",
        "regex": r"""\$\s*\(.*\)\.html\s*\(\s*(?!['\"]\s*['\"])""",
        "vuln_type": "xss",
        "severity": "high",
        "description": "jQuery .html() with dynamic content",
        "cwe_id": "CWE-79",
    },
    # ---- Command Injection (CWE-78) ----
    {
        "name": "os_system_call",
        "regex": r"""os\.system\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format\s*\(|.*\+)""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "os.system() with dynamic input",
        "cwe_id": "CWE-78",
    },
    {
        "name": "subprocess_shell_true",
        "regex": r"""subprocess\.(?:call|run|Popen|check_output|check_call)\s*\([^)]*shell\s*=\s*True""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "subprocess with shell=True",
        "cwe_id": "CWE-78",
    },
    {
        "name": "os_popen",
        "regex": r"""os\.popen\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format|.*\+)""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "os.popen() with dynamic input",
        "cwe_id": "CWE-78",
    },
    {
        "name": "eval_call",
        "regex": r"""(?<!\w)eval\s*\(\s*(?:request|user|input|data|params|args|payload)""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "eval() with user-controlled input",
        "cwe_id": "CWE-78",
    },
    {
        "name": "exec_call",
        "regex": r"""(?<!\w)exec\s*\(\s*(?:request|user|input|data|params|args|payload)""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "exec() with user-controlled input",
        "cwe_id": "CWE-78",
    },
    {
        "name": "backtick_injection_ruby",
        "regex": r"""`[^`]*#\{[^}]*(?:params|request|input)""",
        "vuln_type": "command_injection",
        "severity": "critical",
        "description": "Ruby backtick command with interpolated user input",
        "cwe_id": "CWE-78",
    },
    # ---- Path Traversal (CWE-22) ----
    {
        "name": "path_traversal_open",
        "regex": r"""open\s*\(\s*(?:os\.path\.join\s*\()?.*(?:request|user_input|params|filename|file_path)""",
        "vuln_type": "path_traversal",
        "severity": "high",
        "description": "File open with user-controlled path",
        "cwe_id": "CWE-22",
    },
    {
        "name": "send_file_user_path",
        "regex": r"""send_file\s*\(\s*(?:os\.path\.join\s*\()?.*(?:request|user|params|filename)""",
        "vuln_type": "path_traversal",
        "severity": "high",
        "description": "send_file with user-controlled path component",
        "cwe_id": "CWE-22",
    },
    {
        "name": "path_join_no_sanitize",
        "regex": r"""os\.path\.join\s*\(\s*[^,]+,\s*(?:request\.|params\[|args\[|data\[)""",
        "vuln_type": "path_traversal",
        "severity": "high",
        "description": "os.path.join with unsanitized user input (does not prevent ../)",
        "cwe_id": "CWE-22",
    },
    # ---- Insecure Deserialization (CWE-502) ----
    {
        "name": "pickle_load",
        "regex": r"""pickle\.loads?\s*\(""",
        "vuln_type": "insecure_deserialization",
        "severity": "critical",
        "description": "pickle.load on untrusted data enables arbitrary code execution",
        "cwe_id": "CWE-502",
    },
    {
        "name": "yaml_unsafe_load",
        "regex": r"""yaml\.(?:load|unsafe_load)\s*\([^)]*(?:(?!Loader\s*=\s*yaml\.SafeLoader)[^)]*)\)""",
        "vuln_type": "insecure_deserialization",
        "severity": "critical",
        "description": "yaml.load without SafeLoader",
        "cwe_id": "CWE-502",
    },
    {
        "name": "marshal_load",
        "regex": r"""marshal\.loads?\s*\(""",
        "vuln_type": "insecure_deserialization",
        "severity": "high",
        "description": "marshal.load can execute arbitrary code",
        "cwe_id": "CWE-502",
    },
    {
        "name": "shelve_open",
        "regex": r"""shelve\.open\s*\(\s*(?:request|user|input|params|args)""",
        "vuln_type": "insecure_deserialization",
        "severity": "high",
        "description": "shelve.open with user-controlled path (uses pickle internally)",
        "cwe_id": "CWE-502",
    },
    # ---- Hardcoded Secrets (CWE-798) ----
    {
        "name": "hardcoded_password",
        "regex": r"""(?:password|passwd|pwd)\s*=\s*['\"][^'\"]{4,}['\"]""",
        "vuln_type": "hardcoded_secret",
        "severity": "high",
        "description": "Hardcoded password in source code",
        "cwe_id": "CWE-798",
    },
    {
        "name": "hardcoded_api_key",
        "regex": r"""(?:api[_-]?key|apikey|api_secret)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]""",
        "vuln_type": "hardcoded_secret",
        "severity": "high",
        "description": "Hardcoded API key",
        "cwe_id": "CWE-798",
    },
    {
        "name": "aws_access_key",
        "regex": r"""(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}""",
        "vuln_type": "hardcoded_secret",
        "severity": "critical",
        "description": "AWS access key ID found in source",
        "cwe_id": "CWE-798",
    },
    {
        "name": "generic_secret_assignment",
        "regex": r"""(?:secret|token|auth_token|access_token|private_key)\s*=\s*['\"][^'\"]{8,}['\"]""",
        "vuln_type": "hardcoded_secret",
        "severity": "high",
        "description": "Hardcoded secret/token value",
        "cwe_id": "CWE-798",
    },
    {
        "name": "jwt_hardcoded_secret",
        "regex": r"""(?:jwt|JWT)\.(?:encode|decode)\s*\([^)]*(?:secret|key)\s*=\s*['\"][^'\"]+['\"]""",
        "vuln_type": "hardcoded_secret",
        "severity": "critical",
        "description": "JWT with hardcoded secret key",
        "cwe_id": "CWE-798",
    },
    # ---- Insecure Cryptography (CWE-327 / CWE-328) ----
    {
        "name": "md5_hash",
        "regex": r"""(?:hashlib\.md5|MD5\.new|md5\s*\(|createHash\s*\(\s*['\"]md5['\"])""",
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "description": "MD5 hash used (cryptographically broken)",
        "cwe_id": "CWE-328",
    },
    {
        "name": "sha1_hash",
        "regex": r"""(?:hashlib\.sha1|SHA1\.new|sha1\s*\(|createHash\s*\(\s*['\"]sha1['\"])""",
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "description": "SHA1 hash used (deprecated for security purposes)",
        "cwe_id": "CWE-328",
    },
    {
        "name": "des_cipher",
        "regex": r"""(?:DES\.new|DES3\.new|des-cbc|des-ede3)""",
        "vuln_type": "weak_crypto",
        "severity": "high",
        "description": "DES/3DES cipher used (weak/deprecated)",
        "cwe_id": "CWE-327",
    },
    {
        "name": "ecb_mode",
        "regex": r"""(?:MODE_ECB|AES\.new\s*\([^)]*,\s*AES\.MODE_ECB|ecb|ECB)""",
        "vuln_type": "weak_crypto",
        "severity": "high",
        "description": "ECB mode used (leaks data patterns)",
        "cwe_id": "CWE-327",
    },
    {
        "name": "random_for_security",
        "regex": r"""(?<!\w)random\.(?:random|randint|choice|randrange)\s*\(""",
        "vuln_type": "weak_crypto",
        "severity": "medium",
        "description": "Non-cryptographic random used (use secrets module instead)",
        "cwe_id": "CWE-330",
    },
    # ---- SSRF (CWE-918) ----
    {
        "name": "ssrf_requests",
        "regex": r"""requests\.(?:get|post|put|delete|head|patch)\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format|.*(?:request|user|input|url|params))""",
        "vuln_type": "ssrf",
        "severity": "high",
        "description": "HTTP request with user-controlled URL (SSRF)",
        "cwe_id": "CWE-918",
    },
    {
        "name": "ssrf_urllib",
        "regex": r"""urllib(?:2)?\.(?:urlopen|Request|request\.urlopen)\s*\(\s*(?:f['\"]|['\"].*%|.*(?:request|user|input|url))""",
        "vuln_type": "ssrf",
        "severity": "high",
        "description": "urllib request with user-controlled URL",
        "cwe_id": "CWE-918",
    },
    # ---- LDAP Injection (CWE-90) ----
    {
        "name": "ldap_injection",
        "regex": r"""(?:search_s|search_ext_s|search)\s*\([^)]*(?:f['\"]|['\"].*%|['\"].*\.format)""",
        "vuln_type": "ldap_injection",
        "severity": "high",
        "description": "LDAP query with unsanitized input",
        "cwe_id": "CWE-90",
    },
    # ---- XML External Entity / XXE (CWE-611) ----
    {
        "name": "xxe_etree_parse",
        "regex": r"""(?:etree|ElementTree|minidom|sax)\.parse\s*\(""",
        "vuln_type": "xxe",
        "severity": "high",
        "description": "XML parsing without disabling external entities",
        "cwe_id": "CWE-611",
    },
    {
        "name": "xxe_lxml_no_resolve",
        "regex": r"""lxml\.etree\.(?:parse|fromstring|XML)\s*\(""",
        "vuln_type": "xxe",
        "severity": "high",
        "description": "lxml parsing (check resolve_entities setting)",
        "cwe_id": "CWE-611",
    },
    # ---- Open Redirect (CWE-601) ----
    {
        "name": "open_redirect",
        "regex": r"""redirect\s*\(\s*(?:request\.(?:args|GET|POST|params)|params)\s*(?:\[|\.get\s*\()""",
        "vuln_type": "open_redirect",
        "severity": "medium",
        "description": "Redirect to user-supplied URL without validation",
        "cwe_id": "CWE-601",
    },
    # ---- CORS Misconfiguration (CWE-942) ----
    {
        "name": "cors_wildcard",
        "regex": r"""(?:Access-Control-Allow-Origin|CORS_ORIGIN_ALLOW_ALL|cors_allowed_origins)\s*[:=]\s*['\"]?\*""",
        "vuln_type": "cors_misconfiguration",
        "severity": "medium",
        "description": "CORS allows all origins",
        "cwe_id": "CWE-942",
    },
    {
        "name": "cors_reflect_origin",
        "regex": r"""(?:Access-Control-Allow-Origin)\s*[:=]\s*(?:request\.headers|req\.header|origin)""",
        "vuln_type": "cors_misconfiguration",
        "severity": "high",
        "description": "CORS reflects the request Origin header",
        "cwe_id": "CWE-942",
    },
    # ---- Insecure TLS/SSL (CWE-295) ----
    {
        "name": "ssl_verify_false",
        "regex": r"""verify\s*=\s*False""",
        "vuln_type": "insecure_tls",
        "severity": "high",
        "description": "TLS certificate verification disabled",
        "cwe_id": "CWE-295",
    },
    {
        "name": "ssl_no_check",
        "regex": r"""(?:CERT_NONE|check_hostname\s*=\s*False|ssl\._create_unverified_context)""",
        "vuln_type": "insecure_tls",
        "severity": "high",
        "description": "SSL certificate checking disabled",
        "cwe_id": "CWE-295",
    },
    # ---- Mass Assignment (CWE-915) ----
    {
        "name": "mass_assignment_django",
        "regex": r"""\.objects\.create\s*\(\s*\*\*(?:request\.(?:POST|data|json)|data)""",
        "vuln_type": "mass_assignment",
        "severity": "high",
        "description": "Django ORM create with unpacked user data",
        "cwe_id": "CWE-915",
    },
    {
        "name": "mass_assignment_update",
        "regex": r"""\.update\s*\(\s*\*\*(?:request\.(?:POST|data|json)|data)""",
        "vuln_type": "mass_assignment",
        "severity": "high",
        "description": "ORM update with unpacked user data",
        "cwe_id": "CWE-915",
    },
    # ---- CSRF (CWE-352) ----
    {
        "name": "csrf_exempt_decorator",
        "regex": r"""@csrf_exempt""",
        "vuln_type": "csrf",
        "severity": "medium",
        "description": "CSRF protection disabled on view",
        "cwe_id": "CWE-352",
    },
    {
        "name": "wtf_csrf_disabled",
        "regex": r"""WTF_CSRF_ENABLED\s*=\s*False""",
        "vuln_type": "csrf",
        "severity": "high",
        "description": "Flask-WTF CSRF protection globally disabled",
        "cwe_id": "CWE-352",
    },
    # ---- Information Exposure (CWE-200 / CWE-209) ----
    {
        "name": "debug_mode_production",
        "regex": r"""(?:DEBUG\s*=\s*True|app\.debug\s*=\s*True|debug\s*:\s*true)""",
        "vuln_type": "information_exposure",
        "severity": "medium",
        "description": "Debug mode enabled (may leak stack traces)",
        "cwe_id": "CWE-209",
    },
    {
        "name": "stacktrace_exposure",
        "regex": r"""(?:traceback\.format_exc|traceback\.print_exc|\.stackTrace\s*\(\))""",
        "vuln_type": "information_exposure",
        "severity": "low",
        "description": "Stack trace may be exposed to users",
        "cwe_id": "CWE-209",
    },
    # ---- Insecure Cookie (CWE-614) ----
    {
        "name": "cookie_no_httponly",
        "regex": r"""set_cookie\s*\([^)]*(?:httponly\s*=\s*False)""",
        "vuln_type": "insecure_cookie",
        "severity": "medium",
        "description": "Cookie set without HttpOnly flag",
        "cwe_id": "CWE-1004",
    },
    {
        "name": "cookie_no_secure",
        "regex": r"""set_cookie\s*\([^)]*(?:secure\s*=\s*False)""",
        "vuln_type": "insecure_cookie",
        "severity": "medium",
        "description": "Cookie set without Secure flag",
        "cwe_id": "CWE-614",
    },
    {
        "name": "session_cookie_insecure",
        "regex": r"""SESSION_COOKIE_SECURE\s*=\s*False""",
        "vuln_type": "insecure_cookie",
        "severity": "high",
        "description": "Session cookie transmitted over insecure channel",
        "cwe_id": "CWE-614",
    },
    # ---- Improper Input Validation (CWE-20) ----
    {
        "name": "template_string_injection",
        "regex": r"""(?:Template|Environment)\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format|.*\+\s*(?:request|user|input))""",
        "vuln_type": "ssti",
        "severity": "critical",
        "description": "Server-side template injection via dynamic template string",
        "cwe_id": "CWE-1336",
    },
    {
        "name": "render_template_string_flask",
        "regex": r"""render_template_string\s*\(\s*(?:f['\"]|['\"].*%|['\"].*\.format|.*(?:request|user|input))""",
        "vuln_type": "ssti",
        "severity": "critical",
        "description": "Flask render_template_string with user input (SSTI)",
        "cwe_id": "CWE-1336",
    },
    # ---- Logging Sensitive Data (CWE-532) ----
    {
        "name": "log_password",
        "regex": r"""(?:log(?:ging)?\.(?:info|debug|warning|error)|print)\s*\([^)]*(?:password|passwd|secret|token|api_key|credit_card)""",
        "vuln_type": "sensitive_data_logging",
        "severity": "medium",
        "description": "Sensitive data written to logs",
        "cwe_id": "CWE-532",
    },
    # ---- Prototype Pollution (CWE-1321) ----
    {
        "name": "prototype_pollution_merge",
        "regex": r"""(?:deepMerge|merge|extend|assign)\s*\(\s*(?:target|dest|obj)[^)]*(?:req\.body|req\.query|params|user)""",
        "vuln_type": "prototype_pollution",
        "severity": "high",
        "description": "Object merge with user-controlled data (prototype pollution)",
        "cwe_id": "CWE-1321",
    },
    {
        "name": "proto_access",
        "regex": r"""\[(?:['\"]__proto__['\"]|['\"]constructor['\"]|['\"]prototype['\"])\]""",
        "vuln_type": "prototype_pollution",
        "severity": "medium",
        "description": "Direct access to __proto__ / constructor / prototype",
        "cwe_id": "CWE-1321",
    },
    # ---- Regex DOS / ReDoS (CWE-1333) ----
    {
        "name": "redos_nested_quantifiers",
        "regex": r"""re\.(?:compile|match|search|findall)\s*\(\s*['\"][^'\"]*\([^)]*(?:\+|\*)\)[^'\"]*(?:\+|\*)[^'\"]*['\"]""",
        "vuln_type": "redos",
        "severity": "medium",
        "description": "Regex with nested quantifiers (potential ReDoS)",
        "cwe_id": "CWE-1333",
    },
    # ---- Race Condition / TOCTOU (CWE-367) ----
    {
        "name": "toctou_check_then_open",
        "regex": r"""os\.path\.(?:exists|isfile|isdir)\s*\([^)]+\)[\s\S]{0,80}?open\s*\(""",
        "vuln_type": "race_condition",
        "severity": "medium",
        "description": "TOCTOU: file existence check then open (race condition)",
        "cwe_id": "CWE-367",
    },
]


# ---------------------------------------------------------------------------
# VulnSignatureDB
# ---------------------------------------------------------------------------

class VulnSignatureDB:
    """
    Database-backed store for vulnerability signatures with regex matching
    and confidence tracking.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn = None

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    # ---- CRUD ----

    def add_signature(
        self,
        name: str,
        regex: str,
        vuln_type: str,
        severity: str,
        description: str,
        cwe_id: str,
        confidence: float = 0.5,
        source: str = "learned",
    ) -> str:
        """Add or update a signature.  Returns the signature id."""
        sig_id = hashlib.sha256(
            f"{name}:{vuln_type}:{regex}".encode()
        ).hexdigest()[:16]

        conn = self._get_conn()
        conn.execute(
            """INSERT OR REPLACE INTO signatures
               (id, name, regex, vuln_type, severity, description,
                cwe_id, confidence, true_positives, false_positives,
                total_scans, enabled, source, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,
                       COALESCE((SELECT true_positives FROM signatures WHERE id=?),0),
                       COALESCE((SELECT false_positives FROM signatures WHERE id=?),0),
                       COALESCE((SELECT total_scans FROM signatures WHERE id=?),0),
                       1,?,?,?)""",
            (
                sig_id, name, regex, vuln_type, severity, description,
                cwe_id, confidence,
                sig_id, sig_id, sig_id,
                source,
                _utcnow().isoformat(),
                _utcnow().isoformat(),
            ),
        )
        conn.commit()
        return sig_id

    def match(self, code: str) -> list:
        """Run all enabled signatures against *code*. Return list of match dicts."""
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT * FROM signatures WHERE enabled = 1"
        ).fetchall()

        results = []
        for row in rows:
            try:
                pattern = re.compile(row["regex"], re.IGNORECASE | re.MULTILINE)
            except re.error:
                logger.warning("Invalid regex in signature %s: %s", row["id"], row["regex"])
                continue

            for m in pattern.finditer(code):
                line_no = code[:m.start()].count("\n") + 1
                results.append({
                    "signature_id": row["id"],
                    "name": row["name"],
                    "vuln_type": row["vuln_type"],
                    "severity": row["severity"],
                    "description": row["description"],
                    "cwe_id": row["cwe_id"],
                    "confidence": row["confidence"],
                    "matched_text": m.group()[:200],
                    "line": line_no,
                    "source": row["source"],
                })

            # Bump total_scans
            conn.execute(
                "UPDATE signatures SET total_scans = total_scans + 1 WHERE id = ?",
                (row["id"],),
            )
        conn.commit()
        return results

    def update_confidence(self, sig_id: str, true_positive: bool):
        """Record a true/false-positive observation and recompute confidence."""
        conn = self._get_conn()
        if true_positive:
            conn.execute(
                "UPDATE signatures SET true_positives = true_positives + 1 WHERE id = ?",
                (sig_id,),
            )
        else:
            conn.execute(
                "UPDATE signatures SET false_positives = false_positives + 1 WHERE id = ?",
                (sig_id,),
            )

        row = conn.execute(
            "SELECT true_positives, false_positives FROM signatures WHERE id = ?",
            (sig_id,),
        ).fetchone()
        if row:
            tp, fp = row["true_positives"], row["false_positives"]
            total = tp + fp
            # Bayesian-flavoured confidence: starts at prior, converges to TP rate
            prior = 0.5
            weight = min(total / 20.0, 1.0)  # full weight after 20 observations
            empirical = tp / total if total else 0.5
            new_conf = round((1 - weight) * prior + weight * empirical, 4)
            conn.execute(
                "UPDATE signatures SET confidence = ?, updated_at = ? WHERE id = ?",
                (new_conf, _utcnow().isoformat(), sig_id),
            )
        conn.commit()

    def get_signature(self, sig_id: str) -> dict | None:
        conn = self._get_conn()
        row = conn.execute("SELECT * FROM signatures WHERE id = ?", (sig_id,)).fetchone()
        return dict(row) if row else None

    def get_all(self, enabled_only: bool = True) -> list:
        conn = self._get_conn()
        query = "SELECT * FROM signatures"
        if enabled_only:
            query += " WHERE enabled = 1"
        return [dict(r) for r in conn.execute(query).fetchall()]


# ---------------------------------------------------------------------------
# PatternGenerator
# ---------------------------------------------------------------------------

class PatternGenerator:
    """
    Utilities for deriving new regex patterns from sets of example strings.
    """

    @staticmethod
    def find_common_substrings(examples: list, min_len: int = 4) -> list:
        """
        Return substrings common to *all* examples, longest first, filtered
        to at least *min_len* characters.
        """
        if not examples:
            return []

        def _substrings(s: str, min_l: int) -> set:
            subs = set()
            for length in range(min_l, len(s) + 1):
                for start in range(len(s) - length + 1):
                    subs.add(s[start:start + length])
            return subs

        common = _substrings(examples[0], min_len)
        for ex in examples[1:]:
            common &= _substrings(ex, min_len)

        # Sort longest first, then alphabetically for stability
        return sorted(common, key=lambda s: (-len(s), s))

    @staticmethod
    def create_flexible_regex(examples: list) -> str:
        """
        Build a single regex that matches all *examples* by:
        1. Finding the longest common substring as an anchor.
        2. Allowing flexible gaps (.*?) around it.
        3. Escaping special regex characters in the anchor.
        """
        if not examples:
            return ""
        if len(examples) == 1:
            return re.escape(examples[0].strip())

        # Find common substrings
        common = PatternGenerator.find_common_substrings(examples, min_len=3)
        if not common:
            # Fallback: alternation of escaped examples
            escaped = [re.escape(e.strip()) for e in examples]
            return "(?:" + "|".join(escaped) + ")"

        anchor = common[0]  # longest common substring
        escaped_anchor = re.escape(anchor)

        # Build pattern that uses the anchor with flexible context
        # Find what comes before / after the anchor in each example
        prefixes, suffixes = [], []
        for ex in examples:
            idx = ex.find(anchor)
            if idx >= 0:
                pre = ex[:idx].strip()
                suf = ex[idx + len(anchor):].strip()
                if pre:
                    prefixes.append(pre)
                if suf:
                    suffixes.append(suf)

        # Build prefix pattern
        prefix_pat = ""
        if prefixes:
            prefix_common = PatternGenerator.find_common_substrings(prefixes, min_len=2)
            if prefix_common:
                prefix_pat = re.escape(prefix_common[0]) + r".*?"
            else:
                prefix_pat = r".*?"

        # Build suffix pattern
        suffix_pat = ""
        if suffixes:
            suffix_common = PatternGenerator.find_common_substrings(suffixes, min_len=2)
            if suffix_common:
                suffix_pat = r".*?" + re.escape(suffix_common[0])
            else:
                suffix_pat = r".*?"

        pattern = prefix_pat + escaped_anchor + suffix_pat
        # Trim leading/trailing greedy matchers that do nothing
        pattern = pattern.strip()
        return pattern

    @staticmethod
    def validate_regex(
        pattern: str,
        positive_examples: list,
        negative_examples: list | None = None,
    ) -> dict:
        """
        Test *pattern* against positive and negative examples.
        Returns {valid, true_positives, false_negatives, false_positives, precision, recall}.
        """
        if negative_examples is None:
            negative_examples = []

        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        except re.error as exc:
            return {"valid": False, "error": str(exc)}

        tp = sum(1 for ex in positive_examples if compiled.search(ex))
        fn = len(positive_examples) - tp
        fp = sum(1 for ex in negative_examples if compiled.search(ex))
        tn = len(negative_examples) - fp

        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0

        return {
            "valid": True,
            "true_positives": tp,
            "false_negatives": fn,
            "false_positives": fp,
            "true_negatives": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        }


# ---------------------------------------------------------------------------
# PatternLearner
# ---------------------------------------------------------------------------

class PatternLearner:
    """
    Main class: learns from scan findings, generates new regex detection
    patterns, tracks effectiveness, and manages the pattern lifecycle.
    """

    def __init__(self, db_path: str = "patterns.db"):
        self.db_path = db_path
        self.sig_db = VulnSignatureDB(db_path)
        self.generator = PatternGenerator()
        self.initialize_db()

    # ---- DB bootstrap ----

    def initialize_db(self):
        """Create tables and seed default patterns if the database is fresh."""
        conn = self.sig_db._get_conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS signatures (
                id              TEXT PRIMARY KEY,
                name            TEXT NOT NULL,
                regex           TEXT NOT NULL,
                vuln_type       TEXT NOT NULL,
                severity        TEXT NOT NULL DEFAULT 'medium',
                description     TEXT,
                cwe_id          TEXT,
                confidence      REAL NOT NULL DEFAULT 0.5,
                true_positives  INTEGER NOT NULL DEFAULT 0,
                false_positives INTEGER NOT NULL DEFAULT 0,
                total_scans     INTEGER NOT NULL DEFAULT 0,
                enabled         INTEGER NOT NULL DEFAULT 1,
                source          TEXT NOT NULL DEFAULT 'seed',
                created_at      TEXT,
                updated_at      TEXT
            );

            CREATE TABLE IF NOT EXISTS findings_log (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_hash    TEXT,
                vuln_type       TEXT,
                code_snippet    TEXT,
                confirmed       INTEGER,
                pattern_id      TEXT,
                created_at      TEXT
            );

            CREATE TABLE IF NOT EXISTS examples (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_type       TEXT NOT NULL,
                code_snippet    TEXT NOT NULL,
                is_positive     INTEGER NOT NULL DEFAULT 1,
                created_at      TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_sig_vuln_type ON signatures(vuln_type);
            CREATE INDEX IF NOT EXISTS idx_sig_enabled ON signatures(enabled);
            CREATE INDEX IF NOT EXISTS idx_examples_vuln ON examples(vuln_type);
        """)

        # Seed patterns if the table is empty
        count = conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]
        if count == 0:
            logger.info("Seeding %d vulnerability patterns", len(SEED_PATTERNS))
            for sp in SEED_PATTERNS:
                self.sig_db.add_signature(
                    name=sp["name"],
                    regex=sp["regex"],
                    vuln_type=sp["vuln_type"],
                    severity=sp["severity"],
                    description=sp["description"],
                    cwe_id=sp["cwe_id"],
                    confidence=0.6,
                    source="seed",
                )
        conn.commit()

    # ---- Learning ----

    def learn_from_finding(
        self,
        finding: dict,
        code_context: str,
        confirmed: bool,
    ) -> str:
        """
        Ingest a scan finding.

        Parameters
        ----------
        finding : dict
            Must include at least ``vuln_type`` and optionally ``pattern_id``.
        code_context : str
            The source code snippet surrounding the finding.
        confirmed : bool
            True if the finding was a real vulnerability; False if false positive.

        Returns
        -------
        str
            Action taken: ``"pattern_updated"``, ``"new_example_stored"``, or
            ``"false_positive_recorded"``.
        """
        vuln_type = finding.get("vuln_type", "unknown")
        pattern_id = finding.get("pattern_id") or finding.get("signature_id")
        f_hash = hashlib.sha256(
            f"{vuln_type}:{code_context[:500]}".encode()
        ).hexdigest()[:16]

        conn = self.sig_db._get_conn()

        # Log the finding
        conn.execute(
            """INSERT INTO findings_log (finding_hash, vuln_type, code_snippet, confirmed, pattern_id, created_at)
               VALUES (?,?,?,?,?,?)""",
            (f_hash, vuln_type, code_context[:2000], int(confirmed), pattern_id,
             _utcnow().isoformat()),
        )

        # Store as example for future pattern generation
        conn.execute(
            """INSERT INTO examples (vuln_type, code_snippet, is_positive, created_at)
               VALUES (?,?,?,?)""",
            (vuln_type, code_context[:2000], int(confirmed), _utcnow().isoformat()),
        )
        conn.commit()

        # Update existing pattern confidence if we know which pattern matched
        if pattern_id:
            self.sig_db.update_confidence(pattern_id, confirmed)
            return "pattern_updated"

        if confirmed:
            # We have a confirmed vulnerability with no matching pattern -
            # try to auto-generate one later.  For now, store example.
            return "new_example_stored"
        else:
            return "false_positive_recorded"

    # ---- Pattern generation ----

    def generate_pattern(self, examples: list, vuln_type: str) -> dict:
        """
        Given a list of vulnerable code snippets and a vuln_type, generate a
        new regex pattern and store it.

        Returns
        -------
        dict
            ``{pattern_id, regex, validation}`` or ``{error}``.
        """
        if not examples:
            return {"error": "No examples provided"}

        # Normalise whitespace
        cleaned = [e.strip() for e in examples if e.strip()]
        if not cleaned:
            return {"error": "All examples empty after cleaning"}

        regex = self.generator.create_flexible_regex(cleaned)
        if not regex:
            return {"error": "Could not derive a regex from examples"}

        # Pull negative examples from DB
        conn = self.sig_db._get_conn()
        neg_rows = conn.execute(
            "SELECT code_snippet FROM examples WHERE vuln_type = ? AND is_positive = 0 LIMIT 50",
            (vuln_type,),
        ).fetchall()
        negatives = [r[0] for r in neg_rows]

        validation = self.generator.validate_regex(regex, cleaned, negatives)
        if not validation.get("valid"):
            return {"error": f"Generated regex is invalid: {validation.get('error')}"}

        # Only store if precision is acceptable
        if validation["precision"] < 0.5:
            return {
                "error": "Generated pattern has too low precision",
                "validation": validation,
                "regex": regex,
            }

        name = f"learned_{vuln_type}_{hashlib.md5(regex.encode()).hexdigest()[:8]}"
        sig_id = self.sig_db.add_signature(
            name=name,
            regex=regex,
            vuln_type=vuln_type,
            severity="medium",
            description=f"Auto-learned pattern for {vuln_type}",
            cwe_id="",
            confidence=round(validation["precision"] * 0.5, 4),
            source="learned",
        )

        return {
            "pattern_id": sig_id,
            "regex": regex,
            "validation": validation,
        }

    # ---- Evaluation ----

    def evaluate_pattern(self, pattern_id: str) -> dict:
        """Return effectiveness stats for a single pattern."""
        sig = self.sig_db.get_signature(pattern_id)
        if not sig:
            return {"error": "Pattern not found"}

        tp = sig["true_positives"]
        fp = sig["false_positives"]
        total = tp + fp

        tp_rate = tp / total if total else 0.0
        fp_rate = fp / total if total else 0.0

        # Wilson score lower bound (for ranking)
        if total > 0:
            z = 1.96
            phat = tp / total
            wilson = (phat + z * z / (2 * total) -
                      z * math.sqrt((phat * (1 - phat) + z * z / (4 * total)) / total)) / \
                     (1 + z * z / total)
        else:
            wilson = 0.0

        return {
            "pattern_id": pattern_id,
            "name": sig["name"],
            "vuln_type": sig["vuln_type"],
            "confidence": sig["confidence"],
            "true_positives": tp,
            "false_positives": fp,
            "total_scans": sig["total_scans"],
            "tp_rate": round(tp_rate, 4),
            "fp_rate": round(fp_rate, 4),
            "wilson_score": round(wilson, 4),
            "enabled": bool(sig["enabled"]),
        }

    # ---- Retrieval ----

    def get_active_patterns(self, vuln_type: str = None) -> list:
        """Return all enabled patterns, optionally filtered by vuln_type."""
        conn = self.sig_db._get_conn()
        if vuln_type:
            rows = conn.execute(
                "SELECT * FROM signatures WHERE enabled = 1 AND vuln_type = ? ORDER BY confidence DESC",
                (vuln_type,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM signatures WHERE enabled = 1 ORDER BY confidence DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    # ---- Maintenance ----

    def disable_weak_patterns(self, min_confidence: float = 0.3) -> int:
        """
        Disable patterns whose confidence has fallen below *min_confidence*
        and that have been evaluated at least 10 times.  Returns count disabled.
        """
        conn = self.sig_db._get_conn()
        cur = conn.execute(
            """UPDATE signatures
               SET enabled = 0, updated_at = ?
               WHERE enabled = 1
                 AND confidence < ?
                 AND (true_positives + false_positives) >= 10""",
            (_utcnow().isoformat(), min_confidence),
        )
        conn.commit()
        count = cur.rowcount
        if count:
            logger.info("Disabled %d weak patterns (confidence < %.2f)", count, min_confidence)
        return count

    # ---- Scanning ----

    def scan_with_learned_patterns(self, code: str) -> list:
        """
        Run all enabled signatures against *code*.

        Returns list of dicts with match information.
        """
        return self.sig_db.match(code)

    # ---- Feedback ----

    def record_result(self, pattern_id: str, was_true_positive: bool):
        """Record whether a pattern match was a true or false positive."""
        self.sig_db.update_confidence(pattern_id, was_true_positive)

    # ---- Stats / export / import ----

    def get_pattern_stats(self) -> dict:
        """Aggregate statistics across all patterns."""
        conn = self.sig_db._get_conn()
        rows = conn.execute("SELECT * FROM signatures").fetchall()

        total = len(rows)
        enabled = sum(1 for r in rows if r["enabled"])
        disabled = total - enabled

        by_type = defaultdict(lambda: {"count": 0, "avg_confidence": 0.0})
        total_tp = total_fp = 0
        confidences = []

        for r in rows:
            vt = r["vuln_type"]
            by_type[vt]["count"] += 1
            by_type[vt]["avg_confidence"] += r["confidence"]
            total_tp += r["true_positives"]
            total_fp += r["false_positives"]
            confidences.append(r["confidence"])

        for vt in by_type:
            c = by_type[vt]["count"]
            by_type[vt]["avg_confidence"] = round(by_type[vt]["avg_confidence"] / c, 4) if c else 0

        avg_confidence = round(sum(confidences) / len(confidences), 4) if confidences else 0

        sources = Counter(r["source"] for r in rows)

        return {
            "total_patterns": total,
            "enabled_patterns": enabled,
            "disabled_patterns": disabled,
            "total_true_positives": total_tp,
            "total_false_positives": total_fp,
            "average_confidence": avg_confidence,
            "patterns_by_type": dict(by_type),
            "patterns_by_source": dict(sources),
        }

    def export_patterns(self) -> list:
        """Export all patterns as a list of dicts (suitable for JSON serialization)."""
        return self.sig_db.get_all(enabled_only=False)

    def import_patterns(self, patterns: list) -> int:
        """
        Import patterns from a list of dicts (e.g., from export_patterns()).
        Returns count of patterns imported.
        """
        imported = 0
        for p in patterns:
            try:
                # Validate regex before importing
                re.compile(p["regex"])
            except (re.error, KeyError):
                logger.warning("Skipping invalid pattern during import: %s", p.get("name"))
                continue

            self.sig_db.add_signature(
                name=p.get("name", f"imported_{imported}"),
                regex=p["regex"],
                vuln_type=p.get("vuln_type", "unknown"),
                severity=p.get("severity", "medium"),
                description=p.get("description", ""),
                cwe_id=p.get("cwe_id", ""),
                confidence=p.get("confidence", 0.5),
                source=p.get("source", "imported"),
            )
            imported += 1

        logger.info("Imported %d patterns", imported)
        return imported

    def close(self):
        self.sig_db.close()


# ---------------------------------------------------------------------------
# Module-level convenience
# ---------------------------------------------------------------------------

def create_learner(db_path: str = "patterns.db") -> PatternLearner:
    """Create and return a fully-initialised PatternLearner."""
    return PatternLearner(db_path=db_path)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    learner = create_learner(":memory:")
    stats = learner.get_pattern_stats()
    print(f"Loaded {stats['total_patterns']} patterns "
          f"({stats['enabled_patterns']} enabled)")
    print(f"Pattern types: {list(stats['patterns_by_type'].keys())}")

    # Quick demo scan
    demo_code = """
import os
import pickle

password = "SuperSecret123"
os.system("rm -rf " + user_input)
data = pickle.loads(request.data)
cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
"""
    findings = learner.scan_with_learned_patterns(demo_code)
    print(f"\nDemo scan found {len(findings)} potential issues:")
    for f in findings:
        print(f"  [{f['severity'].upper()}] {f['name']} (line {f['line']}): {f['description']}")

    learner.close()
