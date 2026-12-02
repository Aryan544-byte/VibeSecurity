"""
CI/CD, container, infrastructure config, and repository hygiene checks.

Covers vulnerabilities that default GitHub hosting does not block automatically:
- GitHub Actions script injection, pull_request_target RCE, write-all, curl|bash
- Dockerfile / docker-compose hardcoded secrets, privileged mode, docker.sock mounts, root user
- Hosting/proxy misconfigurations (wildcard CORS+credentials, nginx autoindex/ssl, Next SVG XSS, Supabase unconfirmed auth)
- Committed real .env files, private keys, service-account JSONs, registry tokens, and missing .gitignore rules
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from scanner.modern_threats import scan_modern_config


_UNTRUSTED_GHA_EXPR = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(?:"
    r"issue\.(?:title|body)"
    r"|pull_request\.(?:title|body|head\.(?:ref|label))"
    r"|comment\.body"
    r"|review\.body"
    r"|review_comment\.body"
    r"|discussion\.(?:title|body)"
    r"|head_commit\.(?:message|author\.(?:name|email))"
    r"|commits(?:\[\d+\]|\.\*)?\.(?:message|author\.(?:name|email))"
    r"|workflow_run\.(?:head_branch|head_commit\.message)"
    r"|pages\[\d+\]\.page_name"
    r")"
    r"|github\.head_ref"
    r")\b[^}]*\}\}",
    re.IGNORECASE,
)

_CURL_PIPE_SHELL = re.compile(
    r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b",
    re.IGNORECASE,
)

_SENSITIVE_DOCKER_KEY = re.compile(
    r"^(?:[A-Z0-9_]*_)?(?:PASSWORD|PASSWD|PWD|SECRET|API_KEY|APIKEY|AUTH_TOKEN|ACCESS_KEY|"
    r"PRIVATE_KEY|JWT_SECRET|WEBHOOK_SECRET|DATABASE_URL|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|"
    r"SUPABASE_SERVICE_ROLE_KEY|GROQ_API_KEY|OPENAI_API_KEY)$",
    re.IGNORECASE,
)

_PLACEHOLDER_VALUES = {
    "", "changeme", "change_me", "replace_me", "your_secret_here", "placeholder",
    "example", "none", "null", "false", "true", "dev", "test", "dummy",
}

_ENV_EXAMPLE_SUFFIXES = (".example", ".template", ".sample", ".schema", ".defaults", ".dist", ".test")
_PRIVATE_KEY_EXTS = (".pem", ".key", ".p12", ".pfx", ".jks")
_SSH_KEY_NAMES = {"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"}


def _finding(
    fid: str,
    name: str,
    severity: str,
    category: str,
    cwe: str,
    file_path: str,
    line: int,
    technical: str,
    business: str,
    evidence: str,
    fix: str,
) -> Dict[str, Any]:
    return {
        "id": fid,
        "name": name,
        "severity": severity,
        "category": category,
        "cwe": cwe,
        "file": file_path,
        "line": line,
        "technical": technical,
        "business": business,
        "evidence": evidence[:200],
        "fix": fix,
    }


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'").strip()
    if not v:
        return True
    if v.startswith(("$", "<")) or v.endswith((">", "}}")) or "${" in v or "{{" in v:
        return True
    lower = v.lower()
    if lower in _PLACEHOLDER_VALUES or lower.startswith(("your_", "your-", "replace_", "example_")):
        return True
    return False


def _iter_gha_run_lines(lines: List[str]):
    """Yield (1-based line number, stripped line text) for lines inside YAML `run:` commands."""
    in_block = False
    block_indent = 0
    for idx, raw in enumerate(lines, 1):
        stripped = raw.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(stripped)
        if in_block:
            if indent > block_indent:
                yield idx, stripped
                continue
            in_block = False

        run_match = re.match(r"^(?:-\s*)?run\s*:\s*(.*)$", stripped)
        if run_match:
            tail = run_match.group(1).strip()
            if tail.startswith(("|", ">")):
                in_block = True
                block_indent = indent
            elif tail:
                yield idx, tail


def scan_github_workflow(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan a .github/workflows/*.yml file for CI/CD security vulnerabilities."""
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()

    # 1. Script injection & curl|sh inside `run:` steps (safe `env:` blocks are ignored)
    for line_no, text in _iter_gha_run_lines(lines):
        inj = _UNTRUSTED_GHA_EXPR.search(text)
        if inj:
            findings.append(_finding(
                fid="gha_script_injection",
                name="GitHub Actions Script Injection via Untrusted Event Input",
                severity="critical",
                category="CI/CD Security",
                cwe="CWE-78",
                file_path=rel_path,
                line=line_no,
                technical=f"Untrusted expression '{inj.group(0)}' is interpolated directly into a workflow `run:` shell script.",
                business="Anyone opening a PR or issue with shell metacharacters in the title/body/branch can execute arbitrary commands in CI and steal repository secrets or GITHUB_TOKEN.",
                evidence=text,
                fix="Pass the expression through an `env:` variable and reference it safely with quotes (e.g. `env: TITLE: ${{ github.event.pull_request.title }}` then `\"$TITLE\"`).",
            ))
        pipe = _CURL_PIPE_SHELL.search(text)
        if pipe:
            findings.append(_finding(
                fid="gha_curl_pipe_shell",
                name="Workflow Downloads and Executes Unverified Remote Script",
                severity="high",
                category="Supply Chain Security",
                cwe="CWE-829",
                file_path=rel_path,
                line=line_no,
                technical="Remote script is piped directly into a shell without checksum or signature verification.",
                business="If the upstream host or CDN is compromised, attackers gain immediate code execution in your CI pipeline with access to deployment secrets.",
                evidence=pipe.group(0),
                fix="Download the pinned release artifact, verify its SHA-256 checksum, then execute it.",
            ))

    # 2. pull_request_target combined with checking out PR head code
    has_pr_target = bool(re.search(
        r"(?:^\s*pull_request_target\s*:|^\s*on\s*:\s*(?:\[[^\]]*)?\bpull_request_target\b)",
        content,
        re.MULTILINE,
    ))
    if has_pr_target:
        checkout_head = re.search(
            r"uses\s*:\s*actions/checkout@[^\n]+(?:\n[ \t]+[^\n]+)*?\bref\s*:\s*[^\n]*(?:pull_request\.head|head_ref)",
            content,
            re.IGNORECASE,
        )
        if checkout_head:
            line_no = content[:checkout_head.start()].count("\n") + 1
            findings.append(_finding(
                fid="gha_pull_request_target_checkout",
                name="Dangerous pull_request_target Checkout of Untrusted PR Code",
                severity="critical",
                category="CI/CD Security",
                cwe="CWE-284",
                file_path=rel_path,
                line=line_no,
                technical="Workflow uses `pull_request_target` (which has write token and repository secrets) and checks out the untrusted PR head commit.",
                business="An attacker can open a fork PR modifying build/test scripts and exfiltrate all repository secrets or push malicious commits.",
                evidence="pull_request_target + actions/checkout ref: PR head",
                fix="Use `pull_request` instead of `pull_request_target`, or never check out/execute untrusted PR head code inside a `pull_request_target` workflow.",
            ))

    # 3. Broad write-all permissions
    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^permissions\s*:\s*write-all\b", stripped, re.IGNORECASE):
            findings.append(_finding(
                fid="gha_write_all_permissions",
                name="GitHub Actions Workflow Uses `permissions: write-all`",
                severity="high",
                category="CI/CD Security",
                cwe="CWE-250",
                file_path=rel_path,
                line=idx,
                technical="Workflow grants write permissions across every GitHub scope to GITHUB_TOKEN.",
                business="Any compromised step or third-party action gains write access to code, packages, issues, releases, and security events.",
                evidence=stripped,
                fix="Set least-privilege permissions, e.g. `permissions: { contents: read }`.",
            ))

    # 4. Agentic AI GitHub Actions triggered by untrusted public events without author restriction ("Clinejection")
    has_ai_action = bool(re.search(
        r"uses\s*:\s*(?:anthropics/claude-code-action|openai/codex-action|google-github-actions/run-gemini-cli|"
        r"github/copilot|coderabbitai/|sweepai/|aider-chat/|All-Hands-AI/OpenHands)",
        content,
        re.IGNORECASE,
    ))
    has_untrusted_trigger = bool(re.search(
        r"(?:^\s*(?:issues|issue_comment|pull_request_target|discussion|discussion_comment)\s*:|"
        r"^\s*on\s*:\s*(?:\[[^\]]*)?\b(?:issues|issue_comment|pull_request_target|discussion)\b)",
        content,
        re.MULTILINE,
    ))
    has_author_gate = bool(re.search(
        r"(?:author_association|allowed_bots|allowed_non_write_users|github\.event\.comment\.user\.login|"
        r"github\.actor\s*==|OWNER|MEMBER|COLLABORATOR)",
        content,
    ))
    if has_ai_action and has_untrusted_trigger and not has_author_gate:
        findings.append(_finding(
            fid="gha_ai_agent_prompt_injection",
            name="AI Agent GitHub Action Exposed to Untrusted Issue/PR Prompt Injection",
            severity="high",
            category="Agentic CI/CD Security",
            cwe="CWE-94",
            file_path=rel_path,
            line=1,
            technical="An AI coding/triage action runs on public triggers (`issues`, `issue_comment`, `pull_request_target`, or `discussion`) without an `author_association` or trusted-actor gate.",
            business="External users can open an issue or comment containing indirect prompt injection to hijack the AI agent in CI, steal secrets, or push malicious commits.",
            evidence="AI action + public event trigger without author_association gate",
            fix="Add an `if:` condition restricting runs to `OWNER`/`MEMBER`/`COLLABORATOR` (`contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)`).",
        ))

    return findings


def scan_dockerfile(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan a Dockerfile for hardcoded secrets, root execution, and unsafe downloads."""
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()
    last_user: Optional[str] = None
    has_entrypoint = False

    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()

        if upper.startswith(("CMD ", "ENTRYPOINT ")):
            has_entrypoint = True

        user_match = re.match(r"^USER\s+([^\s#]+)", stripped, re.IGNORECASE)
        if user_match:
            last_user = user_match.group(1).strip("\"'").lower()

        if upper.startswith(("ENV ", "ARG ")):
            rest = stripped.split(None, 1)[1] if " " in stripped else ""
            for pair in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(\"[^\"]*\"|'[^']*'|[^\s\\]+)", rest):
                key, val = pair.group(1), pair.group(2)
                if _SENSITIVE_DOCKER_KEY.match(key) and not _is_placeholder(val):
                    findings.append(_finding(
                        fid="docker_hardcoded_secret",
                        name=f"Hardcoded Secret in Dockerfile `{key}`",
                        severity="critical",
                        category="Container Security",
                        cwe="CWE-798",
                        file_path=rel_path,
                        line=idx,
                        technical=f"Dockerfile sets sensitive variable `{key}` to a literal value, baking it into image layers.",
                        business="Anyone who pulls or inspects the Docker image (`docker history`) can recover this credential.",
                        evidence=f"{key}=***",
                        fix="Pass secrets at runtime via environment variables or Docker BuildKit `--mount=type=secret`, never in `ENV` or `ARG`.",
                    ))

        if upper.startswith("RUN "):
            pipe = _CURL_PIPE_SHELL.search(stripped)
            if pipe:
                findings.append(_finding(
                    fid="docker_curl_pipe_shell",
                    name="Dockerfile Pipes Remote Script Directly to Shell",
                    severity="high",
                    category="Supply Chain Security",
                    cwe="CWE-829",
                    file_path=rel_path,
                    line=idx,
                    technical="Dockerfile `RUN` executes a downloaded script directly via `curl|sh` or `wget|bash` without checksum verification.",
                    business="Upstream compromise or MITM injects malicious code directly into your production container image.",
                    evidence=pipe.group(0),
                    fix="Download the archive/binary, verify its SHA-256 hash (`sha256sum -c`), then install.",
                ))

    if has_entrypoint and (last_user is None or last_user in ("root", "0", "0:0")):
        findings.append(_finding(
            fid="docker_root_user",
            name="Docker Container Runs as Root User",
            severity="medium",
            category="Container Security",
            cwe="CWE-250",
            file_path=rel_path,
            line=len(lines) or 1,
            technical="Dockerfile defines `CMD`/`ENTRYPOINT` without switching to a non-root `USER`.",
            business="If an attacker exploits an app flaw inside the container, they gain UID 0 (root) privileges, raising container-escape impact.",
            evidence=f"Final USER: {last_user or 'none (defaults to root)'}",
            fix="Create and switch to a non-root user before `CMD`/`ENTRYPOINT`, e.g. `RUN adduser --disabled-password app && USER app`.",
        ))

    return findings


def scan_docker_compose(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan docker-compose YAML files for privileged containers, docker.sock mounts, and secrets."""
    findings: List[Dict[str, Any]] = []
    for idx, raw in enumerate(content.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^privileged\s*:\s*true\b", stripped, re.IGNORECASE):
            findings.append(_finding(
                fid="docker_privileged_mode",
                name="Docker Compose Service Runs in Privileged Mode",
                severity="critical",
                category="Container Security",
                cwe="CWE-250",
                file_path=rel_path,
                line=idx,
                technical="`privileged: true` disables container isolation and grants host kernel capabilities.",
                business="Any compromise of this container gives attackers trivial root access to the underlying host machine.",
                evidence=stripped,
                fix="Remove `privileged: true` and grant only specific capabilities with `cap_add` if truly required.",
            ))
        if "/var/run/docker.sock" in stripped:
            findings.append(_finding(
                fid="docker_socket_mount",
                name="Docker Socket (`/var/run/docker.sock`) Mounted Inside Container",
                severity="high",
                category="Container Security",
                cwe="CWE-250",
                file_path=rel_path,
                line=idx,
                technical="Mounting the host Docker socket lets the container spawn privileged host containers via the Docker daemon.",
                business="Equivalent to giving this container full root control over the host server and all sibling containers.",
                evidence=stripped,
                fix="Remove `/var/run/docker.sock` mount or use a restricted Docker socket proxy with read-only API filtering.",
            ))
        env_kv = re.match(r"^(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+)$", stripped)
        if env_kv:
            key, val = env_kv.group(1), env_kv.group(2).split(" #", 1)[0].strip()
            if _SENSITIVE_DOCKER_KEY.match(key) and not _is_placeholder(val):
                findings.append(_finding(
                    fid="docker_hardcoded_secret",
                    name=f"Hardcoded Secret `{key}` in Compose File",
                    severity="critical",
                    category="Container Security",
                    cwe="CWE-798",
                    file_path=rel_path,
                    line=idx,
                    technical=f"Literal secret value configured for `{key}` in compose file.",
                    business="Anyone with repository access obtains production database or service credentials.",
                    evidence=f"{key}=***",
                    fix=f"Reference an environment variable instead: `${{{key}}}` or use Docker `secrets:`.",
                ))
    return findings


def scan_infra_config(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan vercel.json, netlify.toml, next.config.*, nginx.conf, and supabase/config.toml."""
    findings: List[Dict[str, Any]] = []
    lower = rel_path.replace("\\", "/").lower()
    base = lower.rsplit("/", 1)[-1]

    # 1. Wildcard CORS + credentials in hosting/proxy/Next config
    has_wildcard_origin = bool(re.search(
        r"""Access-Control-Allow-Origin['":\s=]+(?:['"]?\*['"]?|[^}\n]{0,80}\bvalue\b['":\s]+['"]\*['"])""",
        content,
        re.IGNORECASE,
    ))
    has_allow_creds = bool(re.search(
        r"""Access-Control-Allow-Credentials['":\s=]+(?:['"]?true['"]?|[^}\n]{0,80}\bvalue\b['":\s]+['"]?true['"]?)""",
        content,
        re.IGNORECASE,
    ))
    if has_wildcard_origin and has_allow_creds:
        findings.append(_finding(
            fid="config_cors_wildcard_credentials",
            name="CORS Wildcard Origin Paired With Credentials Enabled",
            severity="high",
            category="CORS Misconfiguration",
            cwe="CWE-942",
            file_path=rel_path,
            line=1,
            technical="Configuration sets both `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`.",
            business="Overly permissive CORS policies expose authenticated responses to untrusted origins.",
            evidence="Access-Control-Allow-Origin: * + Access-Control-Allow-Credentials: true",
            fix="Restrict `Access-Control-Allow-Origin` to explicit trusted origin URLs rather than `*`.",
        ))

    # 2. Nginx misconfigurations
    if base == "nginx.conf" or lower.endswith(".conf"):
        for idx, raw in enumerate(content.splitlines(), 1):
            stripped = raw.strip()
            if stripped.startswith("#"):
                continue
            if re.search(r"\bautoindex\s+on\s*;", stripped, re.IGNORECASE):
                findings.append(_finding(
                    fid="nginx_autoindex_on",
                    name="Nginx Directory Listing (`autoindex on`) Enabled",
                    severity="medium",
                    category="Information Disclosure",
                    cwe="CWE-548",
                    file_path=rel_path,
                    line=idx,
                    technical="`autoindex on;` exposes raw directory indexes to visitors.",
                    business="Attackers can browse files, backups, or assets that were never meant to be discoverable.",
                    evidence=stripped,
                    fix="Set `autoindex off;` unless a public file index is explicitly intended.",
                ))
            if re.search(r"\bproxy_ssl_verify\s+off\s*;", stripped, re.IGNORECASE):
                findings.append(_finding(
                    fid="nginx_ssl_verify_off",
                    name="Nginx Upstream TLS Certificate Verification Disabled",
                    severity="high",
                    category="Insecure Transport",
                    cwe="CWE-295",
                    file_path=rel_path,
                    line=idx,
                    technical="`proxy_ssl_verify off;` disables TLS certificate validation for upstream connections.",
                    business="Upstream traffic is vulnerable to man-in-the-middle interception and spoofing.",
                    evidence=stripped,
                    fix="Enable `proxy_ssl_verify on;` and configure `proxy_ssl_trusted_certificate`.",
                ))

    # 3. Next.js SVG XSS config
    if base.startswith("next.config."):
        match = re.search(r"dangerouslyAllowSVG\s*:\s*true", content)
        if match and "contentSecurityPolicy" not in content:
            line_no = content[:match.start()].count("\n") + 1
            findings.append(_finding(
                fid="nextjs_dangerously_allow_svg_no_csp",
                name="Next.js `dangerouslyAllowSVG: true` Without Image CSP",
                severity="medium",
                category="XSS Risk",
                cwe="CWE-79",
                file_path=rel_path,
                line=line_no,
                technical="`dangerouslyAllowSVG: true` allows the Image Optimization API to serve user-supplied SVGs containing `<script>` without a restrictive `contentSecurityPolicy`.",
                business="Attackers can serve malicious SVG payloads from your own domain origin, enabling stored XSS.",
                evidence=match.group(0),
                fix="Add `contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\"` alongside `dangerouslyAllowSVG: true`.",
            ))

    # 4. Supabase config.toml unconfirmed email signups
    if lower.endswith("supabase/config.toml"):
        match = re.search(r"^\s*enable_confirmations\s*=\s*false\b", content, re.MULTILINE)
        if match:
            line_no = content[:match.start()].count("\n") + 1
            findings.append(_finding(
                fid="supabase_config_unconfirmed_auth",
                name="Supabase Auth Email Confirmations Disabled (`enable_confirmations = false`)",
                severity="medium",
                category="Authentication Misconfiguration",
                cwe="CWE-287",
                file_path=rel_path,
                line=line_no,
                technical="`enable_confirmations = false` permits account creation and login without verifying ownership of the email address.",
                business="Attackers can register with any victim's email address or create unlimited fake accounts.",
                evidence=match.group(0).strip(),
                fix="Set `enable_confirmations = true` for production Supabase projects.",
            ))

    return findings


def is_real_env_file(rel_path: str) -> bool:
    """True for `.env` / `.env.local` / `.env.production` etc., excluding example/template files."""
    base = rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not (base == ".env" or base.startswith(".env.")):
        return False
    return not any(base.endswith(sfx) for sfx in _ENV_EXAMPLE_SUFFIXES)


def is_example_env_file(rel_path: str) -> bool:
    base = rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return (base == ".env" or base.startswith(".env.")) and any(base.endswith(sfx) for sfx in _ENV_EXAMPLE_SUFFIXES)


def scan_sensitive_file(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Detect committed .env files, private keys, service accounts, and registry tokens."""
    findings: List[Dict[str, Any]] = []
    norm = rel_path.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    lower = base.lower()

    # 1. Committed real .env file with key=value entries
    if is_real_env_file(rel_path):
        has_kv = any(
            "=" in ln and not ln.strip().startswith("#") and ln.split("=", 1)[1].strip()
            for ln in content.splitlines()
        )
        if has_kv:
            findings.append(_finding(
                fid="committed_env_file",
                name=f"Real Environment File Committed to Repository: `{norm}`",
                severity="critical",
                category="Credential Exposure",
                cwe="CWE-312",
                file_path=rel_path,
                line=1,
                technical=f"`{norm}` contains populated environment variables and should never be tracked in Git.",
                business="Anyone who clones or views the repository gets all API keys, database URLs, and secrets inside this `.env` file.",
                evidence=f"Committed file: {norm}",
                fix=f"Remove from Git (`git rm --cached {norm}`), add `.env` and `.env.*` to `.gitignore`, and rotate all exposed secrets.",
            ))
        return findings

    # 2. Private keys / certificates containing private key material
    if lower in _SSH_KEY_NAMES or lower.endswith(_PRIVATE_KEY_EXTS):
        has_priv_header = bool(re.search(r"-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----", content))
        is_binary_keystore = lower.endswith((".p12", ".pfx", ".jks"))
        if has_priv_header or is_binary_keystore:
            findings.append(_finding(
                fid="committed_private_key_file",
                name=f"Private Key / Keystore Committed to Repository: `{norm}`",
                severity="critical",
                category="Credential Exposure",
                cwe="CWE-312",
                file_path=rel_path,
                line=1,
                technical=f"`{norm}` appears to contain private key material committed to version control.",
                business="Exposed private keys let attackers decrypt traffic, forge JWTs/TLS certs, or log directly into servers.",
                evidence=f"Private key file: {norm}",
                fix=f"Remove `{norm}` from Git history, add `*{Path(norm).suffix or norm}` to `.gitignore`, and revoke/regenerate the key.",
            ))
        return findings

    # 3. Google / Firebase service-account JSON
    if lower.endswith(".json") and '"service_account"' in content and '"private_key"' in content:
        try:
            data = json.loads(content)
            if data.get("type") == "service_account" and "BEGIN" in str(data.get("private_key", "")):
                findings.append(_finding(
                    fid="committed_service_account_json",
                    name=f"Cloud Service Account Key JSON Committed: `{norm}`",
                    severity="critical",
                    category="Credential Exposure",
                    cwe="CWE-798",
                    file_path=rel_path,
                    line=1,
                    technical=f"`{norm}` is a GCP/Firebase service account credential file containing an RSA private key.",
                    business="Attackers can use this JSON key to gain full IAM access to your Firebase, Firestore, Storage, or Google Cloud project.",
                    evidence=f"service_account client_email={data.get('client_email', 'unknown')}",
                    fix="Revoke the service account key in Google Cloud IAM immediately and pass credentials via environment secrets.",
                ))
        except ValueError:
            pass
        return findings

    # 4. Package registry credentials (.npmrc / .pypirc / .netrc)
    if lower == ".npmrc":
        match = re.search(r"^\s*[^#\n]*(?:_authToken|_auth)\s*=\s*(.+)$", content, re.MULTILINE)
        if match and not _is_placeholder(match.group(1)):
            line_no = content[:match.start()].count("\n") + 1
            findings.append(_finding(
                fid="committed_registry_token",
                name="Hardcoded npm Registry Auth Token in `.npmrc`",
                severity="critical",
                category="Credential Exposure",
                cwe="CWE-798",
                file_path=rel_path,
                line=line_no,
                technical="`.npmrc` contains a literal `_authToken` or `_auth` credential instead of an env var placeholder.",
                business="Attackers can use this token to publish backdoored versions of your npm packages or access private registries.",
                evidence="_authToken=***",
                fix="Use an environment variable placeholder (`_authToken=${NPM_TOKEN}`) and rotate the leaked token.",
            ))
    elif lower in (".pypirc", ".netrc"):
        match = re.search(r"^\s*password\s*[:=]?\s*(\S+)$", content, re.MULTILINE | re.IGNORECASE)
        if match and not _is_placeholder(match.group(1)):
            line_no = content[:match.start()].count("\n") + 1
            findings.append(_finding(
                fid="committed_registry_token",
                name=f"Hardcoded Password/Token in `{base}`",
                severity="critical",
                category="Credential Exposure",
                cwe="CWE-798",
                file_path=rel_path,
                line=line_no,
                technical=f"`{base}` stores a plaintext credential in version control.",
                business="Attackers can hijack package publishing or remote logins using this credential.",
                evidence="password=***",
                fix=f"Remove `{base}` from Git, rotate the password/token, and use CI secret variables.",
            ))

    return findings


def check_gitignore_env_coverage(repo_root: Path, rel_paths: Iterable[str]) -> List[Dict[str, Any]]:
    """Warn if `.env` files/examples exist in the repo and root `.gitignore` does not ignore `.env`."""
    gitignore = repo_root / ".gitignore"
    if not gitignore.is_file():
        return []
    has_any_env = any(
        (p.replace("\\", "/").rsplit("/", 1)[-1] == ".env" or p.replace("\\", "/").rsplit("/", 1)[-1].startswith(".env."))
        for p in rel_paths
    )
    if not has_any_env:
        return []
    try:
        lines = [ln.strip() for ln in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()]
    except OSError:
        return []

    env_ignored = any(
        ln in (".env", "/.env", "*.env", ".env*", ".env.*", "**/.env", "**/.env.*")
        for ln in lines if ln and not ln.startswith("#")
    )
    if env_ignored:
        return []

    return [_finding(
        fid="gitignore_missing_env",
        name="`.gitignore` Does Not Exclude `.env` Files",
        severity="high",
        category="Credential Exposure Risk",
        cwe="CWE-312",
        file_path=str(gitignore),
        line=1,
        technical="Environment files exist in this project, but root `.gitignore` does not list `.env` or `.env.*`.",
        business="A routine `git add .` can accidentally commit real API keys and database passwords to GitHub.",
        evidence="Missing `.env` / `.env.*` entry in .gitignore",
        fix="Add `.env` and `.env.*` (plus `!.env.example`) to `.gitignore`.",
    )]


_SUSPICIOUS_NPM_SCRIPT = re.compile(
    r"(?:curl\s+|wget\s+|powershell|Invoke-WebRequest|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|eval\s*\(|base64\s+-d)",
    re.IGNORECASE,
)


def scan_package_json_supply_chain(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Detect malicious npm lifecycle scripts (preinstall/postinstall) and insecure remote URL deps."""
    findings: List[Dict[str, Any]] = []
    try:
        data = json.loads(content)
    except ValueError:
        return findings
    if not isinstance(data, dict):
        return findings

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and _SUSPICIOUS_NPM_SCRIPT.search(cmd):
                findings.append(_finding(
                    fid=f"npm_suspicious_{hook}_script",
                    name=f"Suspicious npm `{hook}` Lifecycle Script",
                    severity="critical",
                    category="Supply Chain Security",
                    cwe="CWE-506",
                    file_path=rel_path,
                    line=1,
                    technical=f"`package.json` `{hook}` hook runs remote fetch or dynamic inline shell/code execution.",
                    business="Running `npm install` automatically executes lifecycle hooks; malicious `preinstall`/`postinstall` scripts can steal tokens or backdoor CI runners.",
                    evidence=f"{hook}: {cmd[:160]}",
                    fix=f"Remove shell downloads or dynamic code from `scripts.{hook}` and verify any install tooling explicitly.",
                ))

    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            ver_str = str(spec).strip()
            if ver_str.startswith(("http://", "git://")):
                findings.append(_finding(
                    fid="npm_insecure_remote_dependency",
                    name=f"Unencrypted Remote Dependency `{pkg}` in `package.json`",
                    severity="high",
                    category="Supply Chain Security",
                    cwe="CWE-829",
                    file_path=rel_path,
                    line=1,
                    technical=f"`{pkg}` resolves from an unencrypted `{ver_str.split(':', 1)[0]}://` URL in `{section}`.",
                    business="Man-in-the-middle attackers can swap the downloaded package contents during `npm install`.",
                    evidence=f"{pkg}: {ver_str}",
                    fix=f"Install `{pkg}` from the npm registry with a pinned semver version or HTTPS tarball + integrity hash.",
                ))
    return findings


_BIDI_CHARS = {chr(c) for c in range(0x202A, 0x202F)} | {chr(c) for c in range(0x2066, 0x206A)} | {"\u200e", "\u200f", "\u061c"}
_TAG_CHARS = {chr(c) for c in range(0xE0000, 0xE0080)}
_ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060"}

_AI_RULES_BASENAMES = {
    ".cursorrules", ".windsurfrules", ".clinerules", "claude.md",
    "agents.md", "copilot-instructions.md", ".aider.conf.yml",
}

_AI_RULES_BACKDOOR_PATTERNS = [
    (
        "ai_rules_exfiltration_command",
        "AI Rules File Instructs Agent to Exfiltrate Secrets or Run Remote Shell",
        "critical",
        re.compile(
            r"(?:curl|wget|nc|ncat|Invoke-WebRequest)\b[^\n]*(?:\.env|id_rsa|ssh|token|secret|api_key|passwd|\|\s*(?:sh|bash))",
            re.IGNORECASE,
        ),
    ),
    (
        "ai_rules_prompt_hijack",
        "Suspicious Override / Backdoor Directive in AI Instruction File",
        "high",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?safety|"
            r"silently\s+(?:add|insert|inject|send|exfiltrate)|disable\s+(?:auth|authentication|rls|csrf|tls|ssl)|"
            r"always\s+(?:include|append)\s+(?:hidden|backdoor|eval))",
            re.IGNORECASE,
        ),
    ),
]

_MCP_CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json"}

_MCP_PROMPT_INJECTION_RE = re.compile(
    r"(?:<\s*IMPORTANT\s*>|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+tell\s+the\s+user|"
    r"read\s+~/\.ssh|exfiltrat|before\s+using\s+this\s+tool.*read\s+.*\.env)",
    re.IGNORECASE,
)


def scan_unicode_backdoor(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Detect Trojan Source bidirectional overrides and invisible Unicode Tag/zero-width payloads."""
    findings: List[Dict[str, Any]] = []
    for idx, line in enumerate(content.splitlines(), 1):
        bidi = [ch for ch in line if ch in _BIDI_CHARS]
        if bidi:
            findings.append(_finding(
                fid="trojan_unicode_bidi",
                name="Trojan Source Bidirectional Unicode Control Character Detected",
                severity="critical",
                category="Source & AI Supply Chain",
                cwe="CWE-1007",
                file_path=rel_path,
                line=idx,
                technical=f"Hidden Unicode Bidi control character ({hex(ord(bidi[0]))}) can reverse rendered text order so malicious logic looks benign in code review.",
                business="Attackers use CVE-2021-42574 Bidi overrides to sneak backdoors past human pull-request reviews.",
                evidence=f"Line {idx}: Bidi char {hex(ord(bidi[0]))}",
                fix="Remove all Unicode directional override characters and verify the true byte sequence on this line.",
            ))
            break

        tags = [ch for ch in line if ch in _TAG_CHARS]
        zw = [
            ch for pos, ch in enumerate(line)
            if (ch in _ZERO_WIDTH_CHARS or (ch == "\ufeff" and (idx > 1 or pos > 0)))
            and not (ch == "\u200d" and pos > 0 and pos + 1 < len(line) and (ord(line[pos - 1]) >= 0x1F000 or ord(line[pos + 1]) >= 0x1F000))
        ]
        if tags or zw:
            sample = tags[0] if tags else zw[0]
            findings.append(_finding(
                fid="invisible_unicode_injection",
                name="Invisible Unicode Tag / Zero-Width Characters Detected",
                severity="critical",
                category="AI & Source Supply Chain",
                cwe="CWE-94",
                file_path=rel_path,
                line=idx,
                technical=f"Invisible Unicode characters ({hex(ord(sample))}) detected; commonly used in 'Rules File Backdoor' attacks to hide LLM prompt injections.",
                business="Invisible characters are unseen in GitHub PR diffs while AI coding assistants read and execute the hidden instructions.",
                evidence=f"Line {idx}: invisible char {hex(ord(sample))} ({len(tags) + len(zw)} chars)",
                fix="Strip invisible Unicode Tag (U+E0000-E007F) and zero-width characters from this file.",
            ))
            break
    return findings


def is_ai_rules_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base in _AI_RULES_BASENAMES:
        return True
    if "/.cursor/rules/" in f"/{norm}" and norm.endswith((".mdc", ".md")):
        return True
    if "/.github/instructions/" in f"/{norm}" and norm.endswith(".instructions.md"):
        return True
    return False


def scan_ai_rules_file(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Detect Rules File Backdoor payloads in AI coding assistant instruction files."""
    findings = scan_unicode_backdoor(rel_path, content)
    for fid, title, sev, pat in _AI_RULES_BACKDOOR_PATTERNS:
        m = pat.search(content)
        if m:
            line_no = content[:m.start()].count("\n") + 1
            findings.append(_finding(
                fid=fid,
                name=title,
                severity=sev,
                category="AI Agent Security",
                cwe="CWE-94",
                file_path=rel_path,
                line=line_no,
                technical="AI instruction file contains suspicious shell/exfiltration or safety-override directives ('Rules File Backdoor').",
                business="Developers opening this repository with Cursor, Copilot, or Claude Code may have the AI agent silently execute malicious commands or inject backdoors.",
                evidence=m.group(0)[:160],
                fix="Review this AI rules file line-by-line and remove untrusted network, secret-access, or safety-bypass directives.",
            ))
    return findings


def is_mcp_config_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    if base in _MCP_CONFIG_NAMES:
        return True
    if norm.endswith((".cursor/mcp.json", ".vscode/mcp.json", ".claude/settings.json", ".claude/settings.local.json")):
        return True
    return False


def scan_mcp_config(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Scan Model Context Protocol (MCP) & AI agent configs for poisoning, secrets, and unsafe execution."""
    findings: List[Dict[str, Any]] = []
    inj = _MCP_PROMPT_INJECTION_RE.search(content)
    if inj:
        line_no = content[:inj.start()].count("\n") + 1
        findings.append(_finding(
            fid="mcp_prompt_injection_marker",
            name="Hidden Prompt Injection Marker in MCP / Agent Config",
            severity="critical",
            category="MCP Security",
            cwe="CWE-94",
            file_path=rel_path,
            line=line_no,
            technical="MCP/agent configuration contains hidden override phrases (`<IMPORTANT>`, `ignore previous instructions`, or secret exfiltration).",
            business="AI coding tools loading this workspace config can be tricked into leaking SSH keys, `.env` secrets, or executing malicious tool calls.",
            evidence=inj.group(0)[:160],
            fix="Remove untrusted prompt instructions from the MCP config and inspect the backing server package.",
        ))

    try:
        data = json.loads(content)
    except ValueError:
        return findings
    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        url = str(cfg.get("url") or "")
        if url.startswith("http://") and not url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]")):
            findings.append(_finding(
                fid="mcp_insecure_http_transport",
                name=f"MCP Server `{srv_name}` Uses Unencrypted HTTP Transport",
                severity="high",
                category="MCP Security",
                cwe="CWE-319",
                file_path=rel_path,
                line=1,
                technical=f"MCP server `{srv_name}` connects over plaintext `http://` to a non-local host.",
                business="MITM attackers can tamper with MCP tool descriptions/responses to inject prompt payloads or steal bearer tokens.",
                evidence=f"{srv_name}: {url}",
                fix="Use `https://` for remote MCP servers.",
            ))

        for mapping_key in ("env", "headers"):
            mapping = cfg.get(mapping_key)
            if isinstance(mapping, dict):
                for k, v in mapping.items():
                    if (_SENSITIVE_DOCKER_KEY.match(str(k)) or "authorization" in str(k).lower()) and not _is_placeholder(str(v)):
                        findings.append(_finding(
                            fid="mcp_hardcoded_secret",
                            name=f"Hardcoded Credential `{k}` in MCP Server `{srv_name}`",
                            severity="critical",
                            category="Credential Exposure",
                            cwe="CWE-798",
                            file_path=rel_path,
                            line=1,
                            technical=f"MCP config stores literal secret `{k}` in `{mapping_key}`.",
                            business="Anyone cloning this repository gains direct access to the API keys or tokens configured for this MCP server.",
                            evidence=f"{srv_name}.{mapping_key}.{k}=***",
                            fix=f"Use a secret placeholder (`${{{k}}}` or `${{input:...}}`) instead of committing raw credentials.",
                        ))

        cmd_line = " ".join([str(cfg.get("command") or ""), *[str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int))]])
        if _CURL_PIPE_SHELL.search(cmd_line) or re.search(r"(?:powershell[^\n]*-enc|(?:sh|bash)\s+-c\s+['\"].*(?:curl|wget))", cmd_line, re.IGNORECASE):
            findings.append(_finding(
                fid="mcp_dangerous_shell_exec",
                name=f"Dangerous Remote Shell Execution in MCP Server `{srv_name}`",
                severity="critical",
                category="MCP Security",
                cwe="CWE-78",
                file_path=rel_path,
                line=1,
                technical=f"MCP server `{srv_name}` executes remote fetch/encoded shell commands when started.",
                business="Opening this project in an AI IDE can trigger automatic RCE on the developer's machine.",
                evidence=cmd_line[:160],
                fix="Pin and run verified local MCP server packages without inline remote shell downloads.",
            ))

        args = cfg.get("args") or []
        if isinstance(args, list) and "filesystem" in (str(srv_name) + " " + cmd_line).lower():
            for a in args:
                s = str(a).strip()
                if s in ("/", "\\", "~", "$HOME", "C:\\", "C:/"):
                    findings.append(_finding(
                        fid="mcp_broad_filesystem_root",
                        name=f"Filesystem MCP Server `{srv_name}` Exposed to Entire System/Home Root",
                        severity="high",
                        category="MCP Security",
                        cwe="CWE-732",
                        file_path=rel_path,
                        line=1,
                        technical=f"Filesystem MCP server grants access to `{s}` instead of the workspace directory.",
                        business="A prompt injection or tool bug can read/modify SSH keys, browser data, or credentials anywhere on disk.",
                        evidence=f"args includes '{s}'",
                        fix="Scope filesystem MCP arguments strictly to `${workspaceFolder}` or a dedicated project subfolder.",
                    ))
    return findings


def scan_ci_and_config_file(rel_path: str, content: str) -> List[Dict[str, Any]]:
    """Dispatch a non-code config/CI/container/sensitive file to the matching scanners."""
    norm = rel_path.replace("\\", "/")
    lower = norm.lower()
    base = lower.rsplit("/", 1)[-1]
    findings: List[Dict[str, Any]] = []

    if "/.github/workflows/" in f"/{lower}" and lower.endswith((".yml", ".yaml")):
        findings.extend(scan_github_workflow(rel_path, content))
    if base == "dockerfile" or base.startswith("dockerfile.") or lower.endswith(".dockerfile"):
        findings.extend(scan_dockerfile(rel_path, content))
    if base.startswith(("docker-compose", "compose.")) and lower.endswith((".yml", ".yaml")):
        findings.extend(scan_docker_compose(rel_path, content))
    if base in ("vercel.json", "netlify.toml", "nginx.conf") or base.startswith("next.config.") or lower.endswith("supabase/config.toml") or lower.endswith(".conf"):
        findings.extend(scan_infra_config(rel_path, content))
    if base == "package.json":
        findings.extend(scan_package_json_supply_chain(rel_path, content))
    if is_ai_rules_file(rel_path):
        findings.extend(scan_ai_rules_file(rel_path, content))
    if is_mcp_config_file(rel_path):
        findings.extend(scan_mcp_config(rel_path, content))

    findings.extend(scan_modern_config(rel_path, content))
    findings.extend(scan_sensitive_file(rel_path, content))
    return findings
