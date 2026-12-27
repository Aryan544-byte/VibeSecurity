"""Pure in-memory Python AST security analyzer and false-positive cross-verifier.

Complements Opengrep (which handles JS/TS + Python with taint tracking) by
giving `.py` files real AST-level semantic checks even in offline, sub-second
pre-push hooks or environments where the Opengrep binary is not installed.

Read-only: parses syntax trees with stdlib `ast`; never executes target code.
"""

from __future__ import annotations

import ast
from typing import Any, Dict, List, Set

_METADATA_HOSTS = ("169.254.169.254", "metadata.google.internal", "169.254.170.2")
_SQL_METHODS = {"execute", "executemany"}
_HTTP_CALLS = {
    ("requests", "get"), ("requests", "post"), ("requests", "put"),
    ("requests", "delete"), ("requests", "patch"), ("requests", "request"),
    ("httpx", "get"), ("httpx", "post"), ("httpx", "put"),
    ("httpx", "delete"), ("httpx", "patch"), ("httpx", "request"),
    ("urllib", "urlopen"),
}
_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}

# Regex finding IDs from code_analyzer.py that our AST analysis can cross-verify
# accurately on Python files (suppressing matches inside comments/strings/safe forms).
_AST_VERIFIED_REGEX_IDS = {
    "sql_string_concat": "CWE-89",
    "shell_injection_exec": "CWE-78",
    "eval_with_variable": "CWE-94",
    "insecure_deserialization": "CWE-502",
    "disabled_ssl_verification": "CWE-295",
    "jwt_decode_no_verify": "CWE-345",
    "jwt_signature_disabled": "CWE-347",
}


def _call_name(node: ast.AST) -> str:
    """Return dotted attribute/name string for a call target, e.g. 'os.system'."""
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _is_dynamic_sql_expr(node: ast.AST) -> bool:
    """True when an expression constructs SQL dynamically via f-string, +, %, or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return not (isinstance(node.right, ast.Constant) and isinstance(node.right.value, str))
        if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            return not isinstance(node.left, ast.Constant)
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        return bool(node.args or node.keywords)
    return False


def _is_sql_like(node: ast.AST) -> bool:
    """Heuristic to keep SQL checks focused on actual SQL strings/variables."""
    keywords = ("select ", "insert ", "update ", "delete ", "drop ", "where ", "from ")
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        low = node.value.lower()
        return any(k in low for k in keywords)
    if isinstance(node, ast.JoinedStr):
        text = " ".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)).lower()
        return any(k in text for k in keywords)
    if isinstance(node, ast.BinOp):
        return _is_sql_like(node.left) or _is_sql_like(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _is_sql_like(node.func.value)
    return False


def _is_constant_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _contains_metadata_host(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        low = node.value.lower()
        return any(host in low for host in _METADATA_HOSTS)
    if isinstance(node, ast.JoinedStr):
        return any(_contains_metadata_host(v) for v in node.values)
    if isinstance(node, ast.BinOp):
        return _contains_metadata_host(node.left) or _contains_metadata_host(node.right)
    return False


def _keyword_arg(node: ast.Call, name: str) -> ast.AST | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_request_derived(node: ast.AST, tainted_vars: Set[str]) -> bool:
    """True if AST expression reads from a request object or a variable assigned from one."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted_vars:
            return True
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id in ("request", "req"):
            if sub.attr in ("args", "form", "json", "data", "values", "GET", "POST", "cookies", "headers", "query_params", "params", "body", "query"):
                return True
    return False


def _has_path_sanitizer(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            cname = _call_name(sub.func)
            if cname.endswith(("basename", "secure_filename")):
                return True
    return False


def _is_false_literal(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _dict_sets_verify_sig_false(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and k.value == "verify_signature" and _is_false_literal(v):
            return True
    return False


def _safe_line(lines: List[str], lineno: int) -> str:
    return lines[lineno - 1].strip()[:200] if 0 < lineno <= len(lines) else ""


def _finding(
    fid: str,
    name: str,
    severity: str,
    category: str,
    cwe: str,
    line: int,
    lines: List[str],
    technical: str,
    business: str,
    fix: str,
) -> Dict[str, Any]:
    return {
        "id": fid,
        "name": name,
        "severity": severity,
        "category": category,
        "cwe": cwe,
        "line": line,
        "technical": technical,
        "business": business,
        "evidence": _safe_line(lines, line),
        "fix": fix,
    }


def _collect_tainted_vars(tree: ast.AST) -> Set[str]:
    """Single-pass intra-file taint tracking for request-derived local variables."""
    tainted: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_request_derived(node.value, tainted):
            if _has_path_sanitizer(node.value):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    tainted.add(target.id)
        elif isinstance(node, ast.AnnAssign) and node.value is not None and _is_request_derived(node.value, tainted):
            if _has_path_sanitizer(node.value):
                continue
            if isinstance(node.target, ast.Name):
                tainted.add(node.target.id)
    return tainted


def _collect_dynamic_sql_vars(tree: ast.AST) -> Set[str]:
    sql_vars: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dynamic_sql_expr(node.value) and _is_sql_like(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    sql_vars.add(target.id)
    return sql_vars


def analyze_python_ast(code: str) -> Dict[str, Any]:
    """Analyze Python source purely in-memory via stdlib `ast`.

    Returns:
        {
            "parsed": bool,
            "findings": List[dict],
            "confirmed_cwes": Set[str],
        }
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {"parsed": False, "findings": [], "confirmed_cwes": set()}

    lines = code.splitlines()
    findings: List[Dict[str, Any]] = []
    confirmed_cwes: Set[str] = set()
    seen: Set[tuple] = set()

    tainted_vars = _collect_tainted_vars(tree)
    # Run a second pass to catch simple two-hop assignments (a = request.args['x']; b = a)
    tainted_vars |= _collect_tainted_vars(tree)
    dynamic_sql_vars = _collect_dynamic_sql_vars(tree)

    def add(fid: str, name: str, sev: str, cat: str, cwe: str, line: int, tech: str, biz: str, fix: str) -> None:
        key = (fid, line)
        if key in seen:
            return
        seen.add(key)
        confirmed_cwes.add(cwe)
        findings.append(_finding(fid, name, sev, cat, cwe, line, lines, tech, biz, fix))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _call_name(node.func)
        line = getattr(node, "lineno", 1)

        # 1. SQL Injection (CWE-89)
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_METHODS and node.args:
            first_arg = node.args[0]
            is_bad = (
                (_is_dynamic_sql_expr(first_arg) and _is_sql_like(first_arg))
                or (isinstance(first_arg, ast.Name) and first_arg.id in dynamic_sql_vars)
            )
            if is_bad:
                add(
                    "py_ast_sql_injection",
                    "SQL Injection via Dynamic Query Construction (CWE-89)",
                    "critical",
                    "SQL Injection",
                    "CWE-89",
                    line,
                    f"Call to {node.func.attr}() builds SQL dynamically with non-constant expressions.",
                    "Attackers can bypass authentication, dump every table in your database, or delete production records. "
                    "Data breaches carry statutory fines up to EUR 20M / INR 250 Crore under GDPR / DPDP Act.",
                    "# Use parameterized queries instead of string formatting:\n"
                    "cursor.execute('SELECT * FROM users WHERE name = %s', (name,))",
                )

        # 2. Command Injection (CWE-78)
        if cname in ("os.system", "os.popen") and node.args and not _is_constant_str(node.args[0]):
            add(
                "py_ast_command_injection",
                "OS Command Injection via Non-Constant Shell Call (CWE-78)",
                "critical",
                "Command Injection",
                "CWE-78",
                line,
                f"{cname}() executes a shell command built from dynamic data.",
                "Attackers can run arbitrary shell commands on your server, steal secrets, install malware, or take over infrastructure.",
                "# Pass an argument list without invoking a shell:\n"
                "import subprocess\n"
                "subprocess.run(['tar', 'czf', 'backup.tgz', '--', name], check=True)",
            )
        if cname.startswith("subprocess.") and _keyword_arg(node, "shell") is not None:
            shell_val = _keyword_arg(node, "shell")
            if isinstance(shell_val, ast.Constant) and shell_val.value is True:
                if node.args and not _is_constant_str(node.args[0]):
                    add(
                        "py_ast_command_injection",
                        "OS Command Injection via subprocess(..., shell=True) (CWE-78)",
                        "critical",
                        "Command Injection",
                        "CWE-78",
                        line,
                        f"{cname}() runs a dynamic command string with shell=True.",
                        "Shell interpolation allows attackers to chain commands with ';', '|', or '$()' and compromise the host.",
                        "# Disable shell=True and pass arguments as a list:\n"
                        "subprocess.run(['cmd', '--arg', user_value], shell=False, check=True)",
                    )

        # 3. Dynamic Code Execution (CWE-94) — explicitly allows ast.literal_eval
        if cname in ("eval", "exec") and node.args and not _is_constant_str(node.args[0]):
            add(
                "py_ast_code_injection",
                f"Dynamic Code Execution via {cname}() (CWE-94)",
                "critical",
                "Code Injection",
                "CWE-94",
                line,
                f"{cname}() evaluates non-constant Python code at runtime.",
                "If untrusted data reaches eval()/exec(), attackers get full Remote Code Execution (RCE) on your server.",
                "# Replace eval() with ast.literal_eval() for data, or JSON:\n"
                "import ast\n"
                "value = ast.literal_eval(raw_input)",
            )

        # 4. Unsafe Deserialization (CWE-502) — allows yaml.safe_load & SafeLoader
        if cname in ("pickle.load", "pickle.loads", "marshal.loads", "_pickle.loads"):
            add(
                "py_ast_unsafe_deserialization",
                f"Unsafe Deserialization via {cname}() (CWE-502)",
                "critical",
                "Insecure Deserialization",
                "CWE-502",
                line,
                f"{cname}() can execute arbitrary code when decoding untrusted bytes.",
                "A crafted payload gives attackers immediate Remote Code Execution and full server compromise.",
                "# Use JSON instead of pickle/marshal for untrusted data:\n"
                "import json\n"
                "data = json.loads(raw_bytes)",
            )
        if cname == "yaml.load":
            loader = _keyword_arg(node, "Loader")
            if loader is None and len(node.args) >= 2:
                loader = node.args[1]
            loader_name = _call_name(loader).rsplit(".", 1)[-1] if loader is not None else ""
            if loader_name not in _SAFE_YAML_LOADERS:
                add(
                    "py_ast_unsafe_deserialization",
                    "Unsafe YAML Deserialization via yaml.load() (CWE-502)",
                    "critical",
                    "Insecure Deserialization",
                    "CWE-502",
                    line,
                    "yaml.load() called without SafeLoader allows arbitrary Python object instantiation.",
                    "Attackers can execute arbitrary commands simply by uploading a malicious YAML payload.",
                    "# Always use yaml.safe_load() for untrusted YAML:\n"
                    "import yaml\n"
                    "data = yaml.safe_load(raw_yaml)",
                )

        # 5. Disabled TLS Verification (CWE-295)
        if _is_false_literal(_keyword_arg(node, "verify")) and (
            cname.startswith(("requests.", "httpx."))
        ):
            add(
                "py_ast_tls_disabled",
                "TLS Certificate Verification Disabled (verify=False) (CWE-295)",
                "high",
                "Transport Security",
                "CWE-295",
                line,
                f"{cname}() disables SSL/TLS certificate verification via verify=False.",
                "Attackers on the network can intercept or tamper with API traffic, credentials, and payment webhooks (MITM).",
                "# Remove verify=False so certificates are validated:\n"
                "response = requests.get('https://api.example.com', timeout=10)",
            )

        # 6. JWT Decoded Without Signature Verification (CWE-345 / CWE-347)
        if cname == "jwt.decode":
            verify_kw = _keyword_arg(node, "verify")
            options_kw = _keyword_arg(node, "options")
            if _is_false_literal(verify_kw) or _dict_sets_verify_sig_false(options_kw):
                add(
                    "py_ast_jwt_unverified",
                    "JWT Signature Verification Disabled in jwt.decode() (CWE-347)",
                    "critical",
                    "Broken Authentication",
                    "CWE-347",
                    line,
                    "jwt.decode() explicitly disables cryptographic signature verification.",
                    "Any user can forge an admin JWT token and take over any account without knowing your signing secret.",
                    "# Verify signatures with an explicit algorithm allowlist:\n"
                    "payload = jwt.decode(token, PUBLIC_KEY, algorithms=['RS256'])",
                )

        # 7. SSRF (CWE-918)
        parts = cname.split(".")
        is_http = (
            (len(parts) >= 2 and (parts[0], parts[-1]) in _HTTP_CALLS)
            or cname.endswith("urlopen")
        )
        if is_http and node.args:
            target = node.args[0]
            if _contains_metadata_host(target):
                add(
                    "py_ast_ssrf_metadata",
                    "SSRF Risk: Request Targets Cloud Metadata Endpoint (CWE-918)",
                    "critical",
                    "Server-Side Request Forgery (SSRF)",
                    "CWE-918",
                    line,
                    "Outgoing HTTP request targets a cloud instance metadata address (e.g. 169.254.169.254).",
                    "Attackers can steal IAM cloud credentials and pivot across your entire cloud infrastructure.",
                    "# Block metadata/private IP ranges and require an explicit host allowlist:\n"
                    "ALLOWED_HOSTS = {'api.example.com'}\n"
                    "assert urlparse(url).hostname in ALLOWED_HOSTS",
                )
            elif _is_request_derived(target, tainted_vars):
                add(
                    "py_ast_ssrf",
                    "Server-Side Request Forgery (SSRF) via Request-Derived URL (CWE-918)",
                    "high",
                    "Server-Side Request Forgery (SSRF)",
                    "CWE-918",
                    line,
                    f"{cname}() fetches a URL derived directly from request input without allowlisting.",
                    "Attackers can force your server to probe internal services or steal cloud metadata credentials (e.g. Capital One breach).",
                    "# Validate scheme & hostname against a strict allowlist and block private IPs:\n"
                    "from urllib.parse import urlparse\n"
                    "parsed = urlparse(url)\n"
                    "if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_HOSTS:\n"
                    "    raise ValueError('Untrusted URL')",
                )

        # 8. Path Traversal (CWE-22)
        if cname in ("open", "send_file", "flask.send_file") and node.args:
            path_arg = node.args[0]
            if _is_request_derived(path_arg, tainted_vars) and not _has_path_sanitizer(path_arg):
                add(
                    "py_ast_path_traversal",
                    "Path Traversal via Request-Derived File Path (CWE-22)",
                    "high",
                    "Path Traversal",
                    "CWE-22",
                    line,
                    f"{cname}() opens a file path influenced by request input without basename sanitization.",
                    "Attackers can supply '../../.env' or '../../etc/passwd' to download secrets and private server files.",
                    "# Strip directory components and confirm the resolved path stays inside BASE_DIR:\n"
                    "import os\n"
                    "safe = os.path.basename(filename)\n"
                    "full = os.path.realpath(os.path.join(BASE_DIR, safe))\n"
                    "if not full.startswith(os.path.realpath(BASE_DIR) + os.sep):\n"
                    "    raise PermissionError('Access denied')",
                )

    return {"parsed": True, "findings": findings, "confirmed_cwes": confirmed_cwes}


def filter_regex_false_positives(
    regex_findings: List[Dict[str, Any]],
    ast_result: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Drop regex findings on Python code when the AST parsed cleanly and did not confirm them.

    This eliminates false alarms caused by code inside comments, docstrings,
    literal strings, or safe alternatives like `ast.literal_eval` and `yaml.safe_load`.
    """
    if not ast_result.get("parsed"):
        return regex_findings
    confirmed = ast_result.get("confirmed_cwes", set())
    kept: List[Dict[str, Any]] = []
    for f in regex_findings:
        fid = str(f.get("id", "")).split(":", 1)[0]
        mapped_cwe = _AST_VERIFIED_REGEX_IDS.get(fid)
        if mapped_cwe and mapped_cwe not in confirmed:
            continue
        kept.append(f)
    return kept
