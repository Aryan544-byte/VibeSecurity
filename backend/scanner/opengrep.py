"""
Parser-based analysis with the Opengrep engine and our own rules.

The engine is an external program (LGPL-2.1), run as a separate process on a
temporary copy of the files. It reads code; it never runs it.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from utils.logger import get_logger

logger = get_logger(__name__)

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "security.yml"
TIMEOUT = 180
EXTENSIONS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py")


# Injection-type findings of the older text-matching engines. Where the analyser
# has read the code, its answer replaces theirs.
_OLD_RULE_IDS = {
    "sql_string_concat", "shell_injection_exec", "eval_with_variable", "dom_xss_innerhtml",
    "ssrf_request_forgery", "path_traversal_file_read", "insecure_deserialization",
}
_COVERED_CWES = {"CWE-89", "CWE-78", "CWE-94", "CWE-79", "CWE-22", "CWE-918", "CWE-502"}
_COVERED_CATEGORIES = {
    "sqli", "sql_injection", "rce", "command_injection", "code_injection", "xss",
    "path_traversal", "path-traversal", "ssrf", "deserialization", "insecure_deserialization",
}
_ML_IDS = ("ml_feature_anomaly_eval_usage", "ml_feature_anomaly_exec_usage")

# Dual-layer remediation metadata for every rule in backend/rules/security.yml:
# (plain-English business impact, drop-in hardened code patch).
_REMEDIATION_MAP: Dict[str, tuple[str, str]] = {
    "js-sql-injection": (
        "Attackers can dump your entire database, bypass login, or wipe user records. "
        "Breaches carry statutory penalties up to EUR 20M / INR 250 Crore under GDPR / DPDP Act.",
        "// Use parameterized queries:\n"
        "await db.query('SELECT * FROM users WHERE id = $1', [req.query.id]);",
    ),
    "js-sql-concatenation": (
        "Dynamic SQL string concatenation lets attackers inject SQL syntax to read or alter private records.",
        "// Replace concatenation with bound parameters:\n"
        "await db.query('SELECT * FROM items WHERE name = $1', [name]);",
    ),
    "js-command-injection": (
        "Attackers can run arbitrary shell commands on your server, steal environment secrets, or take over the host.",
        "// Use execFile with an argument array (no shell):\n"
        "import { execFile } from 'node:child_process';\n"
        "execFile('ping', ['-c', '1', host], cb);",
    ),
    "js-code-injection": (
        "Untrusted input executed via eval()/Function() enables full Remote Code Execution (RCE) and total server compromise.",
        "// Never eval request data; parse structured JSON instead:\n"
        "const data = JSON.parse(req.body.payload);",
    ),
    "js-dom-xss": (
        "Attackers can inject scripts into visitors' browsers to steal session tokens, cookies, or perform actions as the user.",
        "// Use textContent for plain text or sanitize HTML with DOMPurify:\n"
        "element.textContent = userInput;\n"
        "// Or: element.innerHTML = DOMPurify.sanitize(html);",
    ),
    "js-dangerously-set-inner-html": (
        "Rendering unvalidated HTML lets attackers execute JavaScript inside logged-in users' sessions (XSS) and hijack accounts.",
        "// Sanitize HTML with DOMPurify before rendering:\n"
        "import DOMPurify from 'dompurify';\n"
        "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
    ),
    "js-path-traversal": (
        "Attackers can supply '../../.env' or '../../etc/passwd' to download credentials, database backups, and source code.",
        "// Strip directory traversal sequences and verify the base directory:\n"
        "const safeName = path.basename(String(req.query.file));\n"
        "const full = path.resolve(BASE_DIR, safeName);\n"
        "if (!full.startsWith(BASE_DIR + path.sep)) return res.sendStatus(403);",
    ),
    "js-ssrf": (
        "Attackers can force your server to access internal services or cloud metadata endpoints and steal IAM credentials.",
        "// Validate URL scheme and hostname against an explicit allowlist:\n"
        "const parsed = new URL(req.body.url);\n"
        "if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {\n"
        "  return res.status(400).json({ error: 'Untrusted host' });\n"
        "}",
    ),
    "js-ssrf-cloud-metadata": (
        "Direct requests to cloud metadata endpoints (169.254.169.254) can leak IAM tokens and compromise your entire cloud account.",
        "// Remove calls to metadata IPs and enforce strict domain allowlisting:\n"
        "const ALLOWED_HOSTS = new Set(['api.example.com']);\n"
        "if (!ALLOWED_HOSTS.has(new URL(target).hostname)) throw new Error('Blocked host');",
    ),
    "js-nosql-injection": (
        "Attackers can send MongoDB operators like {\"$gt\": \"\"} to bypass authentication or dump every user document.",
        "// Validate strict primitive types with Zod or sanitize query objects:\n"
        "import { z } from 'zod';\n"
        "const { email, password } = z.object({ email: z.string().email(), password: z.string() }).parse(req.body);\n"
        "const user = await User.findOne({ email });",
    ),
    "js-open-redirect": (
        "Attackers can craft trusted links on your domain that redirect victims to phishing sites and steal credentials.",
        "// Allow only relative paths or explicitly allowlisted targets:\n"
        "const next = String(req.query.next || '/');\n"
        "res.redirect(ALLOWED_PATHS.has(next) ? next : '/');",
    ),
    "js-jwt-not-verified": (
        "Skipping JWT signature checks lets anyone forge an admin token and access any customer account without a password.",
        "// Verify signature and pin allowed algorithms:\n"
        "const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });",
    ),
    "js-weak-password-hash": (
        "MD5 and SHA-1 hashes can be cracked in seconds if your database leaks, exposing every user's password.",
        "// Use a slow, salted password hash (bcrypt or argon2):\n"
        "const hash = await bcrypt.hash(password, 12);",
    ),
    "js-tls-disabled": (
        "Disabling certificate verification exposes API calls, tokens, and customer data to interception (MITM attacks).",
        "// Re-enable TLS certificate validation (remove rejectUnauthorized: false).",
    ),
    "py-sql-built-from-strings": (
        "Attackers can bypass login, exfiltrate all database records, or delete tables. "
        "Data breaches risk fines up to EUR 20M / INR 250 Crore under GDPR / DPDP Act.",
        "# Pass query values as bound parameters:\n"
        "cursor.execute('SELECT * FROM users WHERE name = %s', (name,))",
    ),
    "py-command-injection": (
        "Attackers can execute arbitrary shell commands on your production server, steal secrets, and take over the machine.",
        "# Pass an argument list with shell=False:\n"
        "import subprocess\n"
        "subprocess.run(['tar', 'czf', 'backup.tgz', '--', name], check=True)",
    ),
    "py-code-injection": (
        "Executing request data via eval()/exec() grants attackers full Remote Code Execution on your backend.",
        "# Use ast.literal_eval() for literals or json.loads() for structured data:\n"
        "import ast\n"
        "value = ast.literal_eval(request.args['value'])",
    ),
    "py-unsafe-deserialization": (
        "Deserializing untrusted pickle/marshal/YAML payloads lets attackers run arbitrary code during parsing.",
        "# Use JSON or yaml.safe_load() instead:\n"
        "import yaml\n"
        "data = yaml.safe_load(raw_payload)",
    ),
    "py-path-traversal": (
        "Attackers can read sensitive server files such as .env secrets, backups, or private keys using '../' sequences.",
        "# Sanitize filenames with os.path.basename / secure_filename and verify BASE_DIR:\n"
        "safe = os.path.basename(filename)\n"
        "full = os.path.realpath(os.path.join(BASE_DIR, safe))\n"
        "assert full.startswith(os.path.realpath(BASE_DIR) + os.sep)",
    ),
    "py-ssrf": (
        "Attackers can abuse your backend to scan internal networks or steal cloud metadata credentials.",
        "# Allow only HTTPS URLs matching an explicit hostname allowlist:\n"
        "parsed = urlparse(url)\n"
        "if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_HOSTS:\n"
        "    raise ValueError('Untrusted URL')",
    ),
    "py-ssrf-cloud-metadata": (
        "Requests to cloud metadata endpoints (169.254.169.254) can leak IAM keys and compromise your cloud environment.",
        "# Remove metadata IP calls and validate target hostnames against an allowlist.",
    ),
    "py-tls-disabled": (
        "Turning off TLS verification lets attackers on the same network intercept credentials and modify API responses.",
        "# Remove verify=False so HTTPS certificates are properly verified:\n"
        "requests.get('https://api.example.com', timeout=10)",
    ),
    "js-llm-output-to-sink": (
        "Prompt injection can steer an LLM into emitting malicious code, SQL, or HTML that executes directly on your app.",
        "// Validate LLM output against a strict Zod schema and never pass it to eval/SQL/innerHTML:\n"
        "const parsed = MySchema.parse(JSON.parse(response.choices[0].message.content));",
    ),
    "py-llm-output-to-sink": (
        "Prompt injection can trick an LLM into generating executable code, shell commands, or SQL run with server privileges.",
        "# Parse LLM output strictly as JSON/Pydantic and reject eval/exec/shell sinks:\n"
        "data = MyModel.model_validate_json(response.choices[0].message.content)",
    ),
}


def superseded(finding: Dict[str, Any]) -> bool:
    """Whether the analyser covers what this older finding claims."""
    rule = str(finding.get("id", "")).split(":", 1)[0]
    if rule in _OLD_RULE_IDS or rule in _ML_IDS:
        return True
    cwe = finding.get("cwe_id") or finding.get("cwe")
    return cwe in _COVERED_CWES or str(finding.get("category", "")).lower() in _COVERED_CATEGORIES


_OTHER_LANGUAGES = re.compile(r"<\?php|\$\w+\s*=|\bpublic\s+(?:static\s+)?(?:class|void)\b|^\s*package\s+\w+|#include\b", re.M)
_JS_OR_PYTHON = re.compile(
    r"\b(?:const|let|var)\s+\w|=>|\bfunction\b|\brequire\(|^\s*(?:import|export)\s|^\s*def\s+\w+\(|"
    r"^\s*from\s+[\w.]+\s+import\b|\b(?:app|router)\.\w+\(", re.M)


def is_supported_code(code: str) -> bool:
    """Pasted code has no file name. Only recognised JavaScript or Python counts."""
    return bool(_JS_OR_PYTHON.search(code)) and not _OTHER_LANGUAGES.search(code)


def engine_path() -> Optional[str]:
    """OPENGREP_PATH, then tools/opengrep in the repository, then PATH."""
    configured = os.getenv("OPENGREP_PATH")
    if configured:
        return configured if Path(configured).is_file() else None
    local = ROOT.parent / "tools" / "opengrep" / ("opengrep.exe" if os.name == "nt" else "opengrep")
    return str(local) if local.is_file() else shutil.which("opengrep")


def analyze_files(files: Dict[str, str]) -> Dict[str, Any]:
    """
    files maps a relative path to its text.
    status "unavailable" or "failed" means the code was NOT analysed this way.
    """
    engine = engine_path()
    if not engine:
        return {"status": "unavailable", "findings": []}
    wanted = {p: c for p, c in files.items() if p.lower().endswith(EXTENSIONS)}
    if not wanted:
        return {"status": "ok", "findings": [], "analysed": set()}

    with tempfile.TemporaryDirectory(prefix="vibe-scan-", ignore_cleanup_errors=True) as folder:
        # Names on disk are ours, so a hostile path cannot leave the folder
        names = {}
        for number, (path, content) in enumerate(wanted.items()):
            name = f"f{number}{Path(path).suffix.lower()}"
            (Path(folder) / name).write_text(content, encoding="utf-8", errors="replace")
            names[name] = path
        try:
            done = subprocess.run(
                [engine, "scan", "--config", str(RULES), "--json", "--quiet",
                 "--taint-intrafile", "--no-git-ignore", "."],
                cwd=folder, capture_output=True, timeout=TIMEOUT,
            )
            report = json.loads(done.stdout.decode("utf-8", "replace"))
            results = report["results"]
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError) as e:
            logger.warning(f"Opengrep did not finish: {type(e).__name__}: {e}")
            return {"status": "failed", "findings": []}
        if done.returncode not in (0, 1):
            logger.warning(f"Opengrep exit code {done.returncode}: {report.get('errors', [])[:2]}")
            return {"status": "failed", "findings": []}

    findings: List[Dict[str, Any]] = []
    seen = set()
    for item in results:
        path = names.get(Path(item["path"]).name)
        if path is None:
            continue
        rule = item["check_id"].rsplit(".", 1)[-1]
        line = item["start"]["line"]
        if (rule, path, line) in seen:
            continue
        seen.add((rule, path, line))
        extra = item.get("extra", {})
        meta = extra.get("metadata", {})
        lines = wanted[path].splitlines()
        business, fix = _REMEDIATION_MAP.get(
            rule,
            ("Found by AST/taint code analysis; review the highlighted data flow before shipping.", None),
        )
        findings.append({
            "id": f"{rule}:{path}:{line}",
            "name": meta.get("title", rule),
            "severity": meta.get("severity", "medium"),
            "category": meta.get("cwe", "Code Analysis"),
            "cwe": meta.get("cwe"),
            "technical": extra.get("message", ""),
            "business": business,
            "evidence": f"{path}:{line}: {lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ''}",
            "file": path,
            "line": line,
            "fix": fix,
        })
    # Files the analyser could not read keep the older findings
    unread = {names.get(Path(str(e.get("path", ""))).name) for e in report.get("errors", [])}
    return {"status": "ok", "findings": findings, "analysed": set(wanted) - unread}
