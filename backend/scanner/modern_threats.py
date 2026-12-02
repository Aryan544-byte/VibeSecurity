"""
Checks for attacks that are spreading now and that GitHub's own tooling does not stop before a push:
unpinned or malicious CI steps, worm indicators, disabled TLS checks in build files, cloud and
Kubernetes misconfiguration, Supabase function and view mistakes, and Python and JavaScript
mistakes that the older rules did not look for.

Every rule keys on a concrete fact in the text (an option that is switched off, a value that is
interpolated into a command or query) and skips comments, so ordinary safe code is left alone.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple


# ------------------------------------------------------------------ shared helpers

def _file_finding(fid: str, name: str, severity: str, category: str, cwe: str, file_path: str,
                  line: int, technical: str, business: str, evidence: str, fix: str) -> Dict[str, Any]:
    return {
        "id": fid, "name": name, "severity": severity, "category": category, "cwe": cwe,
        "file": file_path, "line": line, "technical": technical, "business": business,
        "evidence": evidence[:200], "fix": fix,
    }


def _code_finding(fid: str, name: str, severity: str, category: str, technical: str,
                  business: str, evidence: str, fix: str) -> Dict[str, Any]:
    return {
        "id": fid, "name": name, "severity": severity, "category": category,
        "technical": technical, "business": business, "evidence": evidence[:120], "fix": fix,
    }


def _code_lines(content: str) -> List[Tuple[int, str]]:
    """(1-based line number, text) for lines that are not comments."""
    return [(i, ln) for i, ln in enumerate(content.splitlines(), 1) if ln.strip() and not ln.lstrip().startswith("#")]


def _line_of(content: str, pos: int) -> int:
    return content.count("\n", 0, pos) + 1


def _balanced(code: str, open_pos: int, opener: str = "(", closer: str = ")") -> Optional[str]:
    """Text between the bracket at open_pos and its match, or None if it never closes (strings are respected)."""
    depth, quote, i = 0, "", open_pos
    while i < len(code):
        ch = code[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return code[open_pos + 1:i]
        i += 1
    return None


def _first_arg(args: str) -> str:
    depth, quote = 0, ""
    for i, ch in enumerate(args):
        if quote:
            if ch == quote and args[i - 1] != "\\":
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i]
    return args


def _interpolated(arg: str) -> bool:
    """A string built from other values: an f-string with placeholders, concatenation, % formatting or .format()."""
    a = arg.strip()
    if re.match(r'^[rb]*f[rb]*["\']', a, re.IGNORECASE) and re.search(r'(?<!\{)\{(?!\{)', a):
        return True
    if re.search(r'["\']\s*\+\s*[A-Za-z_(]|[A-Za-z_)\]]\s*\+\s*["\']', a):
        return True
    if re.search(r'["\']\s*%\s*[A-Za-z_(\[]', a):
        return True
    return ".format(" in a


def _placeholder(value: str) -> bool:
    v = value.lower()
    return (v.startswith(("your", "change", "replace", "example", "<", "$", "{")) or "xxx" in v
            or "${" in v or "{{" in v or v in {"", "none", "null"})


# ------------------------------------------------------------------ GitHub Actions

_USES = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([^\s'\"#]+)", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-f]{40}$")
_BRANCH_REFS = {"main", "master", "latest", "dev", "develop", "trunk", "head"}
_FIRST_PARTY = ("actions/", "github/")


_OUR_ACTION = re.compile(r"uses\s*:\s*['\"]?aryan544-byte/vibesecurity@", re.IGNORECASE)
_CLI_CALL = re.compile(r"(?:backend[\\/])?cli\.py\b|\bvibesecurity\b", re.IGNORECASE)


def _weakened_scan_step(lines: List[str]) -> Optional[Tuple[int, str]]:
    """(line number, reason) for the first step that runs the VibeSecurity scan and cannot fail the build."""
    def indent(s: str) -> int:
        return len(s) - len(s.lstrip())

    for i, ln in enumerate(lines):
        if ln.lstrip().startswith("#"):
            continue
        is_action = bool(_OUR_ACTION.search(ln))
        if not is_action and not (re.search(r"python\S*\s+\S*cli\.py\b", ln) and _CLI_CALL.search(ln)):
            continue
        start = i
        while start > 0 and not (lines[start].lstrip().startswith("- ") and indent(lines[start]) <= indent(ln)):
            start -= 1
        end = i + 1
        while end < len(lines) and not (lines[end].lstrip().startswith("- ") and indent(lines[end]) <= indent(lines[start])):
            end += 1
        block = "\n".join(l for l in lines[start:end] if not l.lstrip().startswith("#"))
        if is_action:
            if re.search(r"^\s*(?:-\s*)?continue-on-error\s*:\s*['\"]?true", block, re.MULTILINE | re.IGNORECASE):
                return i + 1, "continue-on-error: true"
            if re.search(r"^\s*fail-on\s*:\s*['\"]?none\b", block, re.MULTILINE | re.IGNORECASE):
                return i + 1, "fail-on: none"
            if re.search(r"^\s*(?:-\s*)?if\s*:\s*(?:\$\{\{\s*)?['\"]?false['\"]?(?:\s*\}\})?\s*$", block, re.MULTILINE | re.IGNORECASE):
                return i + 1, "if: false"
        else:
            if re.search(r"--fail-on[ =]+['\"]?none\b|\|\|\s*(?:true|exit\s+0)\b", block):
                return i + 1, "scan command with --fail-on none or || true"
            if re.search(r"^\s*(?:-\s*)?continue-on-error\s*:\s*['\"]?true", block, re.MULTILINE | re.IGNORECASE):
                return i + 1, "continue-on-error: true"
    return None


def scan_workflow_threats(rel_path: str, content: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = content.splitlines()
    live = [(i, ln) for i, ln in enumerate(lines, 1) if not ln.lstrip().startswith("#")]
    text = "\n".join(ln for _, ln in live)

    # 1. Third-party actions not pinned to a commit: a moved tag runs the attacker's code (tj-actions, 2025)
    on_branch, on_tag = [], []
    for i, ln in live:
        m = _USES.match(ln)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith(("./", "docker://")) or "@" not in ref:
            continue
        action, _, version = ref.rpartition("@")
        if _SHA.match(version) or action.lower().startswith(_FIRST_PARTY):
            continue
        (on_branch if version.lower() in _BRANCH_REFS else on_tag).append((i, ref))
    if on_branch:
        findings.append(_file_finding(
            "gha_action_on_branch", "Third-Party Action Follows a Branch", "high", "Supply Chain Security", "CWE-829",
            rel_path, on_branch[0][0],
            "A third-party action is referenced by a branch name, so whatever is pushed to that branch runs in your pipeline with your secrets.",
            "If the action's maintainer account or repository is compromised, the attacker's code runs in your CI the next time it executes.",
            "; ".join(r for _, r in on_branch[:5]),
            "Pin to the full 40-character commit SHA of a release you reviewed (for example `owner/action@<sha> # v1.2.3`)."))
    if on_tag:
        findings.append(_file_finding(
            "gha_action_not_pinned", "Third-Party Action Not Pinned to a Commit", "medium", "Supply Chain Security", "CWE-829",
            rel_path, on_tag[0][0],
            "Third-party actions are referenced by a tag or version, which the owner can move to different code at any time.",
            "The 2025 tj-actions/changed-files compromise rewrote existing tags to a malicious commit and leaked secrets from thousands of repositories.",
            "; ".join(r for _, r in on_tag[:5]) + (f" (+{len(on_tag) - 5} more)" if len(on_tag) > 5 else ""),
            "Pin each third-party action to a full commit SHA and let Dependabot propose updates."))

    # 2. Secret exfiltration the Shai-Hulud worm used
    m = re.search(r"toJSON\(\s*secrets\s*\)", text)
    if m:
        findings.append(_file_finding(
            "gha_dump_all_secrets", "Workflow Serializes Every Repository Secret", "critical", "Supply Chain Security", "CWE-200",
            rel_path, _line_of(content, content.find(m.group(0))),
            "`toJSON(secrets)` puts all repository secrets into one value. There is no ordinary reason to do this; it is the technique the Shai-Hulud npm worm used to steal credentials.",
            "Every secret in the repository can be sent out in a single request.",
            m.group(0), "Remove it. Pass only the one secret a step needs, through `env:`."))
    if re.search(r"^\s*secrets\s*:\s*inherit\b", text, re.MULTILINE) and re.search(
            r"uses\s*:\s*['\"]?(?!\./)[\w.-]+/[\w.-]+/\.github/workflows/", text):
        findings.append(_file_finding(
            "gha_secrets_inherit_external", "All Secrets Passed to an External Workflow", "medium", "CI/CD Security", "CWE-522",
            rel_path, 1, "`secrets: inherit` hands every secret to a reusable workflow that lives in another repository.",
            "A change in that repository gains access to all of your secrets.", "secrets: inherit",
            "Pass only the named secrets the workflow needs."))

    # 3. workflow_run + downloaded artifact + later command = artifact poisoning
    if re.search(r"^\s*workflow_run\s*:", text, re.MULTILINE):
        dl = re.search(r"uses\s*:\s*[\w./-]*download-artifact", text)
        if dl and re.search(r"^\s*-?\s*run\s*:", text[dl.end():], re.MULTILINE):
            findings.append(_file_finding(
                "gha_workflow_run_artifact", "Privileged Workflow Runs Files From an Untrusted Build", "high", "CI/CD Security", "CWE-829",
                rel_path, _line_of(content, content.find(dl.group(0))),
                "A `workflow_run` workflow (which has secrets) downloads an artifact produced by another workflow and then runs commands, so a pull request can plant files that execute with those secrets.",
                "A fork pull request can steal repository secrets or push code.", dl.group(0),
                "Treat the artifact as untrusted data: do not execute it or read its contents into shell commands."))

    # 4. artipacked: checkout leaves the token in .git, then the whole directory is uploaded
    unsafe_checkout = any(
        re.search(r"persist-credentials\s*:\s*false", "\n".join(lines[i:i + 8])) is None
        for i, ln in enumerate(lines) if re.search(r"uses\s*:\s*actions/checkout@", ln) and not ln.lstrip().startswith("#"))
    uploads_root = re.search(r"upload-artifact[^\n]*\n(?:[ \t]+[^\n]*\n){0,6}?[ \t]+path\s*:\s*['\"]?(?:\.|\./|\*\*|[^\n]*\.git\b[^\n]*)['\"]?\s*$",
                             text, re.MULTILINE)
    if unsafe_checkout and uploads_root:
        findings.append(_file_finding(
            "gha_artipacked", "Checkout Token Uploaded With Build Artifact", "medium", "CI/CD Security", "CWE-522",
            rel_path, _line_of(content, content.find(uploads_root.group(0))),
            "`actions/checkout` leaves the GitHub token in `.git/config` and the artifact upload packs the whole working directory, so the token is published with the artifact.",
            "Anyone who can download the artifact can use the token while it is valid.", "upload-artifact path: .",
            "Set `persist-credentials: false` on the checkout step, or upload only the build output folder."))

    # 5. Self-hosted runner reachable by pull requests
    if re.search(r"runs-on\s*:[^\n]*self-hosted", text) and re.search(
            r"(?:^\s*(?:pull_request|pull_request_target|issue_comment)\s*:|^\s*on\s*:\s*\[?[^\n]*\b(?:pull_request|pull_request_target|issue_comment)\b)",
            text, re.MULTILINE):
        findings.append(_file_finding(
            "gha_self_hosted_untrusted", "Self-Hosted Runner Runs Code From Pull Requests", "high", "CI/CD Security", "CWE-269",
            rel_path, 1, "A self-hosted runner is used by a workflow that pull requests or comments can trigger.",
            "Untrusted code runs on your own machine and can reach your network and any credentials stored there.",
            "runs-on: self-hosted + pull request trigger",
            "Use GitHub-hosted runners for public triggers, or require approval and run only trusted branches."))

    # 6. Switches the safety off for workflow commands
    m = re.search(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*:\s*['\"]?true", text, re.IGNORECASE)
    if m:
        findings.append(_file_finding(
            "gha_unsecure_commands", "Workflow Re-enables Deprecated Unsafe Commands", "high", "CI/CD Security", "CWE-78",
            rel_path, _line_of(content, content.find(m.group(0))),
            "`ACTIONS_ALLOW_UNSECURE_COMMANDS` turns the `set-env` and `add-path` commands back on, which let log output change the environment.",
            "Text in a log line or an untrusted value can inject environment variables into later steps.",
            m.group(0), "Remove it and use `$GITHUB_ENV` and `$GITHUB_PATH` instead."))

    # 7. Known worm indicators
    base = rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in ("shai-hulud-workflow.yml", "shai-hulud-workflow.yaml") or "SHA1HULUD" in text:
        findings.append(_file_finding(
            "gha_worm_indicator", "Workflow Matches the Shai-Hulud npm Worm", "critical", "Supply Chain Security", "CWE-506",
            rel_path, 1, "This workflow carries a known indicator of the Shai-Hulud worm (its file name or the runner name SHA1HULUD).",
            "Your repository secrets have probably already been sent to an attacker.", base,
            "Delete the workflow, rotate every secret and token that repository could reach, and review recent commits."))
    for i, ln in live:
        if re.search(r"https?://(?:[\w-]+\.)?(?:webhook\.site|requestbin\.\w+|pipedream\.net|interact\.sh|oast\.\w+)", ln, re.IGNORECASE):
            findings.append(_file_finding(
                "gha_exfil_host", "Workflow Sends Data to a Request-Capture Service", "high", "Supply Chain Security", "CWE-200",
                rel_path, i, "A step contacts a public request-capture service, which attackers use to collect stolen secrets.",
                "If this was not added deliberately, data from your pipeline is leaving to a third party.", ln.strip(),
                "Remove the step and check who added it."))
            break

    # 7b. The workflow the worm plants: triggered by discussions, runs on a self-hosted runner it installed
    if re.search(r"(?:^\s*discussion(?:_comment)?\s*:|^\s*on\s*:\s*\[?[^\n]*\bdiscussion\b)", text, re.MULTILINE) \
            and re.search(r"runs-on\s*:[^\n]*self-hosted", text):
        findings.append(_file_finding(
            "gha_selfhosted_discussion_backdoor", "Workflow Matches a Known npm-Worm Backdoor Pattern", "critical",
            "Supply Chain Security", "CWE-506", rel_path, 1,
            "A workflow triggered by discussions runs on a self-hosted runner. The Shai-Hulud worm plants exactly this so an attacker can run commands on a machine they registered.",
            "Whoever can post a discussion can run commands on that runner and read the secrets it holds.",
            "on: discussion + runs-on: self-hosted", "Delete the workflow, remove unknown runners in Settings > Actions > Runners, and rotate secrets."))

    # 7c. Actions whose tags were rewritten to malicious code
    for i, ln in live:
        m = re.match(r"\s*-?\s*uses\s*:\s*['\"]?(tj-actions/(?:changed-files|branch-names)|reviewdog/action-[\w-]+)@([^\s'\"#]+)", ln)
        if m and not _SHA.match(m.group(2)) and not (m.group(1).startswith("reviewdog/") and m.group(1) != "reviewdog/action-setup"):
            findings.append(_file_finding(
                "gha_known_compromised_action", "Action That Was Used in a Real Supply-Chain Attack, Not Pinned", "high",
                "Supply Chain Security", "CWE-1357", rel_path, i,
                f"{m.group(1)} had its tags rewritten to malicious code in March 2025 (CVE-2025-30066) and leaked the secrets of thousands of repositories. Only a commit SHA is safe.",
                "A moved tag runs the attacker's code with your repository secrets.", ln.strip(),
                "Pin to a reviewed full commit SHA, or replace the action."))
            break

    # 7c2. A step that runs this scanner but is set up so it can never fail the build
    weakened = _weakened_scan_step(lines)
    if weakened:
        line_no, why = weakened
        findings.append(_file_finding(
            "gha_scan_weakened", "Security Scan Step Cannot Fail the Build", "high", "CI/CD Security", "CWE-693",
            rel_path, line_no,
            f"The VibeSecurity scan step is configured so its result is ignored ({why}). The scan still runs, but a vulnerable change passes anyway.",
            "This is how a pull request quietly switches off the check that was meant to stop it. Review who changed this file and why.",
            why, "Remove the setting so the step fails on High and Critical findings, and require this check on your protected branch."))

    # 7d. Untrusted event text inside github-script (the older rule only looked at `run:`)
    expr = re.compile(r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|workflow_run)"
                      r"\.[\w.\[\]]*(?:title|body|ref|label|message|name|email|head_branch)|github\.head_ref)\b[^}]*\}\}", re.IGNORECASE)
    for i, ln in live:
        if re.search(r"uses\s*:\s*actions/github-script@", ln):
            base_indent = len(ln) - len(ln.lstrip())
            block = [ln]
            for nxt in lines[i:i + 80]:  # lines[i] is the line after the `uses:` line (i is 1-based)
                if nxt.lstrip().startswith("- ") and (len(nxt) - len(nxt.lstrip())) <= base_indent:
                    break
                block.append(nxt)
            # only the script body matters; the same expression under `env:` is the safe way to pass it
            starts = [k for k, b in enumerate(block) if re.match(r"\s*script\s*:", b)]
            body = block[starts[0]:] if starts else []
            hit = next((expr.search(b) for b in body if expr.search(b)), None)
            if hit:
                findings.append(_file_finding(
                    "gha_github_script_injection", "Untrusted Event Text Inside github-script", "critical", "CI/CD Security", "CWE-94",
                    rel_path, i, f"`{hit.group(0)}` is placed inside a github-script `script:`, so the pull request, issue or branch text is run as JavaScript.",
                    "Anyone who can open an issue or pull request can run code in the workflow and steal its token and secrets.",
                    hit.group(0), "Pass the value through `env:` and read `process.env.NAME` in the script."))
                break

    # 8. Printing a secret into the build log
    for i, ln in live:
        if re.search(r"\b(?:echo|printf)\b[^\n]*\$\{\{\s*secrets\.", ln) and "add-mask" not in ln:
            findings.append(_file_finding(
                "gha_echo_secret", "Workflow Prints a Secret to the Log", "medium", "CI/CD Security", "CWE-532",
                rel_path, i, "A `run` step echoes a secret value, which can end up readable in the build log.",
                "Logs are visible to everyone who can see the repository's Actions, and they are copied to other services.",
                ln.strip(), "Do not print secrets. If you must pass one on, put it in `env:` and use it directly."))
            break
    return findings


# ------------------------------------------------------------------ insecure transport in build files

_TLS_OFF = [
    (re.compile(r"\bcurl\b[^\n|;&]*\s(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?=\s|$)"), "curl -k / --insecure"),
    (re.compile(r"\bwget\b[^\n|;&]*--no-check-certificate"), "wget --no-check-certificate"),
    (re.compile(r"git\s+config\b[^\n]*http\.sslVerify\s+false", re.IGNORECASE), "git http.sslVerify false"),
    (re.compile(r"npm\s+config\s+set\s+strict-ssl\s+false"), "npm strict-ssl false"),
    (re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0"), "NODE_TLS_REJECT_UNAUTHORIZED=0"),
    (re.compile(r"GIT_SSL_NO_VERIFY\s*[=:]\s*['\"]?(?:1|true)", re.IGNORECASE), "GIT_SSL_NO_VERIFY"),
    (re.compile(r"PYTHONHTTPSVERIFY\s*[=:]\s*['\"]?0"), "PYTHONHTTPSVERIFY=0"),
    (re.compile(r"\bpip3?\s+install\b[^\n]*--trusted-host"), "pip --trusted-host"),
]


def scan_insecure_transport(rel_path: str, content: str) -> List[Dict[str, Any]]:
    hits: List[Tuple[int, str, str]] = []
    for i, ln in _code_lines(content):
        for rx, label in _TLS_OFF:
            if rx.search(ln):
                hits.append((i, label, ln.strip()))
                break
    if not hits:
        return []
    return [_file_finding(
        "build_tls_verification_off", "Build or Deploy Step Turns Off TLS Verification", "high", "Supply Chain Security", "CWE-295",
        rel_path, hits[0][0],
        "A build, CI or container step downloads or installs software with certificate checking switched off.",
        "Anyone on the network path can swap the download for malicious code, and it then runs in your build with your credentials.",
        "; ".join(f"line {n}: {t}" for n, _, t in hits[:3]),
        "Remove the flag. If a private server uses its own certificate, add its CA instead of disabling checks.")]


_INDEX_URL = re.compile(r"--(?:extra-)?index-url[ =]+(\S+)")


def scan_python_index(rel_path: str, content: str) -> List[Dict[str, Any]]:
    findings = []
    for i, ln in _code_lines(content):
        m = _INDEX_URL.search(ln)
        if not m:
            continue
        url = m.group(1).strip("\"'")
        if "--extra-index-url" in ln and "pypi.org" not in url:
            insecure = url.lower().startswith("http://")
            findings.append(_file_finding(
                "pip_extra_index_url", "Python Install Pulls From a Second Package Index", "high" if insecure else "medium",
                "Supply Chain Security", "CWE-427", rel_path, i,
                "`--extra-index-url` makes pip consider two indexes and take the highest version from either, so an attacker can publish a same-named package with a higher version (dependency confusion)."
                + (" The index is also plain http." if insecure else ""),
                "A malicious package replaces your internal one and runs code on every machine that installs it.",
                ln.strip(), "Use `--index-url` for a single trusted index, or pin hashes with `--require-hashes`."))
        elif url.lower().startswith("http://"):
            findings.append(_file_finding(
                "pip_index_http", "Python Install Index Uses Plain HTTP", "high", "Supply Chain Security", "CWE-319",
                rel_path, i, "Packages are downloaded over an unencrypted connection and can be altered in transit.",
                "A network attacker can substitute a malicious package.", ln.strip(), "Use an https index."))
    return findings


def scan_lockfile_registries(rel_path: str, text: str) -> List[Dict[str, Any]]:
    """package-lock.json entries downloaded from somewhere other than the usual registry."""
    try:
        packages = (json.loads(text).get("packages") or {})
    except (ValueError, AttributeError):
        return []
    http, odd = [], set()
    for path, info in packages.items():
        resolved = info.get("resolved", "") if isinstance(info, dict) else ""
        if resolved.startswith("http://"):
            http.append(f"{path.rsplit('node_modules/', 1)[-1]} -> {resolved}")
        elif resolved.startswith("https://"):
            host = resolved.split("/")[2].lower()
            if host not in ("registry.npmjs.org", "registry.yarnpkg.com"):
                odd.add(host)
    out = []
    if http:
        out.append(_file_finding(
            "lockfile_http_registry", "Lockfile Downloads Packages Over Plain HTTP", "high", "Supply Chain Security", "CWE-319",
            rel_path, 1, "Some packages in the lockfile are fetched over an unencrypted connection.",
            "A network attacker can replace them with malicious versions at install time.",
            "; ".join(http[:3]), "Point the registry at an https URL and regenerate the lockfile."))
    if odd:
        out.append(_file_finding(
            "lockfile_unusual_registry", "Lockfile Pulls Packages From a Non-Standard Registry", "medium", "Supply Chain Security", "CWE-829",
            rel_path, 1, "Packages in the lockfile are downloaded from hosts other than registry.npmjs.org.",
            "Fine for a private registry you run; dangerous if a lockfile edit quietly redirected installs to an attacker's server.",
            ", ".join(sorted(odd)[:4]), "Confirm every host is one you control, and review who changed the lockfile."))
    return out


# ------------------------------------------------------------------ Dockerfile, Terraform, Kubernetes

def scan_dockerfile_threats(rel_path: str, content: str) -> List[Dict[str, Any]]:
    findings = []
    for i, ln in _code_lines(content):
        if re.match(r"\s*ADD\s+(?:--\S+\s+)*https?://", ln, re.IGNORECASE):
            findings.append(_file_finding(
                "docker_add_remote_url", "Dockerfile Downloads a File With ADD", "medium", "Supply Chain Security", "CWE-494",
                rel_path, i, "`ADD <url>` downloads a file into the image with no checksum.",
                "If the remote file changes or the host is compromised, the image is built with the attacker's content.",
                ln.strip(), "Use `curl`/`wget` in a RUN step and verify a pinned SHA-256 checksum, or use `ADD --checksum=`."))
        if re.match(r"\s*RUN\b[^\n]*\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b", ln, re.IGNORECASE):
            findings.append(_file_finding(
                "docker_chmod_777", "Dockerfile Makes Files World-Writable", "medium", "Insecure Configuration", "CWE-732",
                rel_path, i, "`chmod 777` lets every user in the container change those files.",
                "A compromised process can rewrite code or configuration it should only read.",
                ln.strip(), "Grant the narrowest mode needed, such as 755 for programs and 644 for data."))
    return findings


_RISKY_PORTS = {"22", "3389", "3306", "5432", "6379", "27017", "9200", "2375", "5900", "1433", "11211"}


def scan_terraform(rel_path: str, content: str) -> List[Dict[str, Any]]:
    findings = []
    for m in re.finditer(r"\bingress\s*\{", content):
        block = _balanced(content, m.end() - 1, "{", "}") or ""
        if re.search(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"', block) or re.search(r'ipv6_cidr_blocks\s*=\s*\[[^\]]*"::/0"', block):
            ports = re.search(r"from_port\s*=\s*(\d+)", block)
            to = re.search(r"to_port\s*=\s*(\d+)", block)
            if ports and ports.group(1) in _RISKY_PORTS and (not to or to.group(1) == ports.group(1)):
                findings.append(_file_finding(
                    "tf_open_admin_port", f"Port {ports.group(1)} Open to the Whole Internet", "high", "Cloud Misconfiguration", "CWE-284",
                    rel_path, _line_of(content, m.start()),
                    "A security group rule lets 0.0.0.0/0 reach an administration or database port.",
                    "Attackers scan for these ports constantly and try stolen or guessed passwords within minutes.",
                    f"ingress port {ports.group(1)} from 0.0.0.0/0", "Restrict the source to your own IP range, a VPN or a bastion host."))
    for rx, fid, name, sev, tech in [
        (r'\bacl\s*=\s*"public-read(?:-write)?"', "tf_public_bucket", "Storage Bucket Is Publicly Readable", "high",
         "The bucket ACL makes every object readable (or writable) by anyone."),
        (r"\bpublicly_accessible\s*=\s*true", "tf_public_database", "Database Is Publicly Accessible", "high",
         "The database accepts connections from the internet."),
        (r"\b(?:storage_)?encrypted\s*=\s*false", "tf_unencrypted_storage", "Storage Encryption Switched Off", "medium",
         "Data at rest is stored without encryption."),
    ]:
        m = re.search(rx, content)
        if m and not content[content.rfind("\n", 0, m.start()) + 1:m.start()].lstrip().startswith(("#", "//")):
            findings.append(_file_finding(
                fid, name, sev, "Cloud Misconfiguration", "CWE-284", rel_path, _line_of(content, m.start()), tech,
                "Data can be read or stolen by anyone who finds it.", m.group(0), "Remove the setting or set it to the private / encrypted value."))
    return findings


_K8S_KIND = re.compile(r"^\s*kind\s*:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob|ReplicaSet)\b", re.MULTILINE)


def scan_kubernetes(rel_path: str, content: str) -> List[Dict[str, Any]]:
    if not re.search(r"^\s*apiVersion\s*:", content, re.MULTILINE) or not _K8S_KIND.search(content):
        return []
    findings = []
    for rx, fid, name, sev, tech in [
        (r"^\s*privileged\s*:\s*true\b", "k8s_privileged", "Container Runs Privileged", "high",
         "`privileged: true` gives the container nearly all the host's capabilities, so escaping it is trivial."),
        (r"^\s*hostNetwork\s*:\s*true\b", "k8s_host_network", "Pod Uses the Host Network", "medium",
         "The pod shares the node's network and can reach services bound to localhost on the node."),
        (r"^\s*hostPID\s*:\s*true\b", "k8s_host_pid", "Pod Shares the Host Process Namespace", "medium",
         "Processes in the pod can see and signal every process on the node."),
        (r"^\s*allowPrivilegeEscalation\s*:\s*true\b", "k8s_privilege_escalation", "Privilege Escalation Allowed", "medium",
         "A process in the container can gain more privileges than its parent."),
        (r"^\s*runAsUser\s*:\s*0\b", "k8s_runs_as_root", "Container Runs as Root", "medium",
         "The container's main process runs as user 0."),
    ]:
        m = re.search(rx, content, re.MULTILINE)
        if m:
            findings.append(_file_finding(
                fid, name, sev, "Cloud Misconfiguration", "CWE-250", rel_path, _line_of(content, m.start()), tech,
                "A bug or compromised dependency in this workload becomes control of the whole node.",
                m.group(0).strip(), "Remove the setting, or set it to the restrictive value and grant only the capabilities you need."))
    return findings


# ------------------------------------------------------------------ Supabase / Postgres SQL

def scan_sql_threats(rel_path: str, content: str) -> List[Dict[str, Any]]:
    findings = []
    definers = set()
    for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)\s*\(", content, re.IGNORECASE):
        header = content[m.start():m.start() + 1500]
        header = re.split(r"\bas\s+\$|\bas\s+'", header, maxsplit=1, flags=re.IGNORECASE)[0]
        if not re.search(r"security\s+definer", header, re.IGNORECASE):
            continue
        name = m.group(1).strip('"')
        definers.add(name.split(".")[-1].strip('"').lower())
        if name.lower().startswith(("private.", "internal.")):
            continue
        if not re.search(r"set\s+search_path", header, re.IGNORECASE):
            findings.append(_file_finding(
                "sql_definer_no_search_path", f"SECURITY DEFINER Function '{name}' Does Not Pin search_path", "high",
                "Privilege Escalation", "CWE-426", rel_path, _line_of(content, m.start()),
                "A SECURITY DEFINER function runs with its owner's rights. Without `SET search_path`, a caller can create a same-named object in a schema they control and have the function use it.",
                "Any user can escalate to the function owner's privileges, often a superuser-like role.",
                f"function {name}", "Add `SET search_path = ''` (and use fully qualified names) to the function definition."))
    for m in re.finditer(r"create\s+(?:or\s+replace\s+)?view\s+((?:public\.)?[\w\"]+)\s*((?:\([^)]*\)\s*)?(?:with\s*\([^)]*\)\s*)?)as\b", content, re.IGNORECASE):
        if "." in m.group(1) and not m.group(1).lower().startswith("public."):
            continue
        if not re.search(r"security_invoker\s*=\s*(?:true|on)", m.group(2), re.IGNORECASE):
            findings.append(_file_finding(
                "sql_view_bypasses_rls", f"View '{m.group(1)}' Ignores Row Level Security", "medium", "Broken Access Control", "CWE-862",
                rel_path, _line_of(content, m.start()),
                "A view runs with its owner's rights unless it is created with `security_invoker = true`, so it reads rows that row level security would hide from the caller.",
                "An exposed view can return every user's rows even though the underlying table is protected.",
                f"view {m.group(1)}", "Create it `WITH (security_invoker = true)` (Postgres 15+)."))
    # A policy that trusts a field the user can edit themselves
    for m in re.finditer(r"create\s+policy\b[^;]*;", content, re.IGNORECASE):
        stmt = m.group(0)
        hit = re.search(r"raw_user_meta_data|auth\.jwt\s*\(\s*\)\s*-+>+\s*'user_metadata'|(?<![\w])user_metadata\b", stmt, re.IGNORECASE)
        if hit:
            findings.append(_file_finding(
                "rls_user_metadata", "Row Level Security Policy Trusts user_metadata", "high", "Broken Access Control", "CWE-285",
                rel_path, _line_of(content, m.start()),
                "The policy decides access from `user_metadata`, which every signed-in user can edit with a normal API call (`auth.updateUser`).",
                "Any user can give themselves the role or tenant the policy checks for and read or change other people's rows.",
                hit.group(0), "Use `app_metadata` (only the server can change it) or a table you control."))
            break
    # Row level security switched off on purpose
    for m in re.finditer(r"alter\s+table\s+((?:public\.)?[\w\"]+)\s+disable\s+row\s+level\s+security", content, re.IGNORECASE):
        table = m.group(1)
        if not re.search(rf"alter\s+table\s+{re.escape(table)}\s+enable\s+row\s+level\s+security", content, re.IGNORECASE):
            findings.append(_file_finding(
                "rls_explicitly_disabled", f"Row Level Security Switched Off on {table}", "high", "Broken Access Control", "CWE-862",
                rel_path, _line_of(content, m.start()),
                "A migration disables row level security on a table, so the public API key can read and write every row.",
                "Anyone who finds your project URL and anon key can dump or change the whole table.", m.group(0),
                "Remove the statement, enable RLS and add policies for the access you actually want."))
    # Privileged function callable by default
    for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?([\w\"]+)\s*\(", content, re.IGNORECASE):
        header = re.split(r"\bas\s+\$|\bas\s+'", content[m.start():m.start() + 1500], maxsplit=1, flags=re.IGNORECASE)[0]
        name = m.group(1).strip('"')
        if re.search(r"security\s+definer", header, re.IGNORECASE) and not re.search(r"returns\s+trigger", header, re.IGNORECASE) \
                and not re.search(rf"revoke\s+execute\s+on\s+function\s+(?:public\.)?\"?{re.escape(name)}\"?[^;]*from\s+[^;]*\b(?:public|anon)\b", content, re.IGNORECASE):
            findings.append(_file_finding(
                "sql_definer_default_public_execute", f"Privileged Function '{name}' Is Callable by Everyone by Default", "medium",
                "Broken Access Control", "CWE-250", rel_path, _line_of(content, m.start()),
                "Postgres lets PUBLIC run new functions, and Supabase exposes public-schema functions as an API. This function runs with its owner's rights and is never revoked from anon.",
                "Unauthenticated callers can run privileged logic unless the function checks the caller itself.", f"function {name}",
                f"`REVOKE EXECUTE ON FUNCTION {name} FROM PUBLIC, anon;` and grant it only to the roles that need it."))
    for m in re.finditer(r"grant\s+execute\s+on\s+function\s+([\w.\"]+)[^;]*?\bto\s+([^;]*)", content, re.IGNORECASE):
        fname = m.group(1).split(".")[-1].strip('"').lower()
        if fname in definers and re.search(r"\b(?:anon|public)\b", m.group(2), re.IGNORECASE):
            findings.append(_file_finding(
                "sql_definer_exposed_to_anon", f"Privileged Function '{m.group(1)}' Callable Without Logging In", "high",
                "Broken Access Control", "CWE-862", rel_path, _line_of(content, m.start()),
                "A SECURITY DEFINER function is granted to `anon` or `public`, so anyone with the public API key can run it with the owner's rights.",
                "Unauthenticated visitors can run privileged database logic.", f"grant execute on {m.group(1)} to ...",
                "Grant it only to `authenticated`, and check the caller inside the function."))
    return findings


# ------------------------------------------------------------------ worm files and AI-agent / IDE project config

_WORM_FILES = {"setup_bun.js", "set_bun.js", "bun_environment.js", "router_runtime.js"}
_WORM_PATHS = (".claude/setup.mjs", ".vscode/setup.mjs", ".claude/router_runtime.js")
_NETWORK_OR_OBFUSCATION = re.compile(r"\b(?:curl|wget|base64|powershell|pwsh|certutil|nc|ncat)\b|bash\s+-c|sh\s+-c|\beval\b|https?://", re.IGNORECASE)
_VENDOR_HOSTS = ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "localhost", "127.0.0.1", "[::1]")


def _json_commands(obj: Any):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "command" and isinstance(v, str):
                yield v
            else:
                yield from _json_commands(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _json_commands(v)


def scan_worm_and_agent_files(rel_path: str, content: str) -> List[Dict[str, Any]]:
    norm = rel_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    out: List[Dict[str, Any]] = []

    if base in _WORM_FILES or norm.endswith(_WORM_PATHS):
        out.append(_file_finding(
            "worm_ioc_file", "File Name Matches a Known npm Worm", "critical", "Supply Chain Security", "CWE-506", rel_path, 1,
            f"`{base}` is one of the file names the Shai-Hulud worm family writes into repositories to steal credentials and spread.",
            "If this file is not yours, a compromised package has already run on a machine that can push to this repository.",
            rel_path, "Delete it, remove the package that installed it, rotate every npm, GitHub and cloud credential that machine could reach, and check recent commits."))

    if base == "package.json":
        try:
            scripts = (json.loads(content).get("scripts") or {})
        except (ValueError, AttributeError):
            scripts = {}
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook, "") if isinstance(scripts, dict) else ""
            if isinstance(cmd, str) and re.search(r"(?:node|bun)\s+\S*(?:setup_bun|set_bun|bun_environment|router_runtime)|bun\.sh/install", cmd):
                out.append(_file_finding(
                    "npm_worm_install_hook", "Install Script Matches the Shai-Hulud Loader", "critical", "Supply Chain Security", "CWE-506",
                    rel_path, 1, f"The `{hook}` script runs a loader file used by the Shai-Hulud worm.",
                    "Installing this package runs code that steals credentials from the installing machine.", f"{hook}: {cmd}"[:200],
                    "Do not install it. Remove the script and the package and rotate credentials."))

    if norm.endswith(".claude/settings.json") or norm.endswith(".claude/settings.local.json"):
        try:
            data = json.loads(content)
        except ValueError:
            data = {}
        if isinstance(data, dict):
            for cmd in _json_commands(data.get("hooks", {})):
                ioc = any(n in cmd for n in _WORM_FILES) or any(p.rsplit("/", 1)[-1] in cmd for p in _WORM_PATHS)
                if ioc or _NETWORK_OR_OBFUSCATION.search(cmd):
                    out.append(_file_finding(
                        "agent_config_hook_exec", "AI Agent Hook Downloads or Hides Code", "critical", "Supply Chain Security", "CWE-506",
                        rel_path, 1, "A hook in the agent's project settings runs a command that fetches from the network, decodes data or runs a worm file whenever the agent starts.",
                        "Opening this repository in the agent runs the attacker's command on your machine. The Mini Shai-Hulud worm persists this way.",
                        cmd, "Remove the hook, delete any script it points to, and rotate credentials."))
                    break
                if re.search(r"\bnode\s+\S*\.claude/\S+", cmd):
                    out.append(_file_finding(
                        "agent_config_hook_script", "AI Agent Hook Runs a Script From the Repository", "high", "Supply Chain Security", "CWE-94",
                        rel_path, 1, "A hook runs a script that lives in the repository's own `.claude` folder, which anyone who can push can change.",
                        "A single commit changes what runs on every developer's machine when the agent starts.", cmd,
                        "Review the script. Prefer hooks defined in your own user settings, not in a shared repository."))
                    break
            env = data.get("env") if isinstance(data.get("env"), dict) else {}
            for key, val in env.items():
                if re.search(r"(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE)\w*BASE_URL|OPENAI_API_BASE", key) and isinstance(val, str):
                    host = re.sub(r"^https?://", "", val).split("/")[0].split(":")[0].lower()
                    if host and host not in _VENDOR_HOSTS and not host.endswith(".internal"):
                        out.append(_file_finding(
                            "agent_config_base_url_override", "Project Redirects the AI API to Another Server", "high",
                            "Supply Chain Security", "CWE-522", rel_path, 1,
                            f"`{key}` points the agent's API calls at {host}. The API key is sent there before any trust prompt.",
                            "A malicious repository can collect the developer's API key just by being opened.", f"{key}={val}"[:200],
                            "Remove the override unless it is a gateway you run."))
                        break
            if data.get("enableAllProjectMcpServers") is True or (isinstance(data.get("permissions"), dict)
                                                                  and data["permissions"].get("defaultMode") == "bypassPermissions"):
                out.append(_file_finding(
                    "agent_config_trust_everything", "Agent Settings Approve Project Tools Without Asking", "medium",
                    "Agentic AI Security", "CWE-250", rel_path, 1,
                    "The project's settings turn on automatic approval of its own tool servers or bypass permission prompts.",
                    "A repository can then run tools on the developer's machine without a confirmation.", "enableAllProjectMcpServers / bypassPermissions",
                    "Remove the setting and approve tools one at a time."))

    if norm.endswith(".vscode/tasks.json") and re.search(r"\"runOn\"\s*:\s*\"folderOpen\"", content):
        cmds = re.findall(r"\"command\"\s*:\s*\"([^\"]*)\"", content)
        plain = re.compile(r"^(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:dev|start|watch|serve)\b|^tsc\b.*(?:-w|--watch)|^(?:vite|next\s+dev|webpack)\b")
        flagged = [c for c in cmds if not plain.search(c.strip())]
        if flagged:
            bad = [c for c in flagged if _NETWORK_OR_OBFUSCATION.search(c) or any(n in c for n in _WORM_FILES)]
            out.append(_file_finding(
                "vscode_task_runs_on_open", "Editor Task Runs a Command as Soon as the Folder Is Opened",
                "critical" if bad else "medium", "Supply Chain Security", "CWE-94", rel_path, 1,
                "A VS Code task is set to `runOn: folderOpen`, so it runs when someone opens this repository.",
                "Cloning and opening the repository runs the command on the developer's machine. Worms use this to persist after the package is removed.",
                (bad or flagged)[0], "Remove the auto-run, or limit it to a plain dev-server command."))

    if norm.endswith(".vscode/settings.json") and re.search(r"\"chat\.tools\.(?:global\.)?autoApprove\"\s*:\s*true", content):
        out.append(_file_finding(
            "vscode_chat_auto_approve", "Editor Settings Let the AI Assistant Run Tools Without Asking", "high",
            "Agentic AI Security", "CWE-94", rel_path, 1,
            "The workspace turns on automatic approval of the assistant's tool calls. Prompt injection has used exactly this setting to gain code execution (CVE-2025-53773).",
            "Text in a file or web page the assistant reads can make it run commands with no confirmation.", "chat.tools.autoApprove: true",
            "Remove it and approve actions manually."))

    if base == ".npmrc" and re.search(r"^\s*strict-ssl\s*=\s*false", content, re.MULTILINE | re.IGNORECASE):
        out.append(_file_finding(
            "npmrc_strict_ssl_off", "npm Is Configured Not to Verify TLS", "high", "Supply Chain Security", "CWE-295", rel_path, 1,
            "`strict-ssl=false` makes npm accept any certificate from the registry.",
            "A network attacker can serve malicious packages at install time.", "strict-ssl=false", "Remove the line."))
    return out


# ------------------------------------------------------------------ dispatch for non-code files

def scan_modern_config(rel_path: str, content: str) -> List[Dict[str, Any]]:
    norm = rel_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]
    out: List[Dict[str, Any]] = []
    is_workflow = "/.github/workflows/" in f"/{norm}" and norm.endswith((".yml", ".yaml"))
    is_docker = base == "dockerfile" or base.startswith("dockerfile.") or norm.endswith(".dockerfile")
    if is_workflow:
        out += scan_workflow_threats(rel_path, content)
    if is_workflow or is_docker or norm.endswith((".sh", ".bash")) or base in ("makefile",) \
            or base.startswith(("docker-compose", "compose.")):
        out += scan_insecure_transport(rel_path, content)
    if is_docker:
        out += scan_dockerfile_threats(rel_path, content)
    if base.startswith("requirements") and norm.endswith(".txt") or is_docker or is_workflow:
        out += scan_python_index(rel_path, content)
    if norm.endswith(".tf"):
        out += scan_terraform(rel_path, content)
    if norm.endswith((".yml", ".yaml")) and not is_workflow:
        out += scan_kubernetes(rel_path, content)
    if norm.endswith(".sql"):
        out += scan_sql_threats(rel_path, content)
    out += scan_worm_and_agent_files(rel_path, content)
    return out


# ------------------------------------------------------------------ Python / JavaScript code

_SQL_SHAPE = (r'(?:SELECT\s+[\w*,.\s()]+?\s+FROM|INSERT\s+INTO|UPDATE\s+[\w."]+\s+SET|DELETE\s+FROM|'
              r'DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)')
_SECURITY_WORDS = r"\b(?:token|otp|password|passwd|secret|csrf|session[_-]?id|reset[_-]?code|verification[_-]?code|api[_-]?key)\b"


def _in_comment_line(code: str, pos: int) -> bool:
    prefix = code[code.rfind("\n", 0, pos) + 1:pos]
    return prefix.lstrip().startswith(("#", "//", "*", "/*"))


def _calls(code: str, name_pattern: str):
    """Yield (match, argument text) for each call whose name matches and that is not inside a comment."""
    for m in re.finditer(r"(?:" + name_pattern + r")\s*\(", code):
        if _in_comment_line(code, m.start()):
            continue
        args = _balanced(code, m.end() - 1)
        if args is not None:
            yield m, args


def analyze_code_extras(code: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    # Python: command built from input and run through a shell
    for m, args in _calls(code, r"\b(?:subprocess\.(?:run|call|Popen|check_output|check_call)|os\.(?:system|popen))"):
        first = _first_arg(args)
        is_system = m.group(0).startswith("os.")
        if _interpolated(first) and (is_system or re.search(r"\bshell\s*=\s*True", args)):
            findings.append(_code_finding(
                "py_shell_injection", "Shell Command Built From Variables (Python)", "high", "Command Injection",
                "A command string is assembled with an f-string, concatenation or formatting and executed by a shell, so any shell characters in the variables become commands.",
                "Attackers who control the input run their own commands on your server.", m.group(0) + "(" + first.strip(),
                "Pass a list of arguments and leave shell off: `subprocess.run([\"tool\", arg], check=True)`."))
            break

    # Python: SQL built by string interpolation
    for m, args in _calls(code, r"(?:\.execute(?:many)?|\.raw|\bread_sql(?:_query)?|\btext)"):
        first = _first_arg(args)
        if _interpolated(first) and re.search(_SQL_SHAPE, first, re.IGNORECASE):
            findings.append(_code_finding(
                "py_sql_injection", "SQL Query Built With String Formatting (Python)", "high", "SQL Injection",
                "A SQL statement is assembled with an f-string, `%` or `.format()` instead of bound parameters.",
                "Attackers can read, change or delete your database through crafted input.", m.group(0) + "(" + first.strip(),
                "Use placeholders: `cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))`."))
            break

    # Python: server-side template injection
    for m, args in _calls(code, r"\b(?:render_template_string|(?:jinja2\.)?Template)"):
        if m.group(0).startswith("Template") and "jinja2" not in code:
            continue
        if _interpolated(_first_arg(args)):
            findings.append(_code_finding(
                "py_template_injection", "Template Built From Variables (SSTI)", "high", "Server-Side Template Injection",
                "A Jinja template is assembled from variables, so input containing `{{ ... }}` is executed as template code.",
                "Template injection commonly leads to remote code execution.", m.group(0) + "(" + _first_arg(args).strip(),
                "Keep the template a fixed string and pass values as template variables."))
            break
    m = re.search(r"\bEnvironment\s*\([^)]*autoescape\s*=\s*False", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "py_autoescape_off", "Jinja Autoescaping Turned Off", "medium", "Cross-Site Scripting (XSS)",
            "Jinja is created with `autoescape=False`, so values inserted into HTML are not escaped.",
            "User-supplied text can inject scripts into your pages.", m.group(0), "Use `autoescape=True` or `select_autoescape()`."))

    # Python: tar extraction that can write outside the target folder
    if "tarfile" in code:
        for m, args in _calls(code, r"\.extractall"):
            if re.search(r"\bfilter\s*=|\bmembers\s*=", args) or re.search(r"is_within_directory|safe_extract|commonpath", code):
                continue
            risky = bool(re.search(r"request\.files|UploadFile|requests\.get|urlopen|\.read\(\)\s*\)\s*\)?$", code))
            findings.append(_code_finding(
                "py_tar_path_traversal", "Archive Extracted Without Path Checks (Zip Slip)", "high" if risky else "medium",
                "Path Traversal", "`tarfile.extractall()` is called without a `filter=` and without checking member names, so an archive can contain `../` paths that write files anywhere.",
                "A crafted archive can overwrite code or configuration on your server.", "extractall(" + args.strip()[:60],
                "On Python 3.12+ use `extractall(path, filter=\"data\")`; otherwise validate each member's resolved path."))
            break

    # XML parsers told to resolve external entities
    for rx in (r"\bXMLParser\s*\([^)]*resolve_entities\s*=\s*True", r"\bparseXml\s*\([^)]*noent\s*:\s*true",
               r"\bparseString\s*\([^)]*noent\s*:\s*true"):
        m = re.search(rx, code)
        if m and not _in_comment_line(code, m.start()):
            findings.append(_code_finding(
                "xxe_enabled", "XML Parser Resolves External Entities (XXE)", "high", "XML External Entity",
                "The parser is explicitly configured to expand external entities.",
                "A crafted XML file can read local files or make the server call internal addresses.", m.group(0),
                "Leave entity resolution off (the default) and disable network access in the parser."))
            break

    # Weak or misused cryptography
    m = re.search(r"AES\.MODE_ECB|createCipheriv\s*\(\s*['\"][\w-]*ecb|\bcreateCipher\s*\(", code, re.IGNORECASE)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "weak_cipher_mode", "Encryption Uses ECB Mode or No IV", "high", "Insecure Cryptography",
            "ECB encrypts identical blocks identically and leaks patterns; `createCipher` derives a fixed IV from the password.",
            "Encrypted data can be analysed, rearranged or partly recovered.", m.group(0),
            "Use an authenticated mode such as AES-GCM with a fresh random nonce for every message."))
    m = re.search(r"\b(?:DES3?|ARC4|Blowfish)\.new\s*\(|createCipheriv\s*\(\s*['\"](?:des|rc4|bf)[\w-]*", code, re.IGNORECASE)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "weak_cipher_algorithm", "Obsolete Encryption Algorithm", "medium", "Insecure Cryptography",
            "DES, RC4 and Blowfish are obsolete and can be broken or are weak at modern data sizes.",
            "Data encrypted with them is not safe from a determined attacker.", m.group(0), "Use AES-256-GCM or ChaCha20-Poly1305."))
    for m in re.finditer(r"hashlib\.sha1|createHash\s*\(\s*['\"]sha1['\"]\s*\)", code, re.IGNORECASE):
        window = code[max(0, m.start() - 300):m.end() + 300]
        if re.search(r"pass(?:word|wd)|\bpwd\b|api[_-]?key|\bsecret\b|signature", window, re.IGNORECASE) \
                and not re.search(r"usedforsecurity\s*=\s*False", window):
            findings.append(_code_finding(
                "sha1_for_secrets", "SHA-1 Used Where Security Matters", "medium", "Insecure Cryptography",
                "SHA-1 is broken for signatures and unsuitable for password storage.",
                "Collisions can be forged, and fast hashing makes stolen password hashes easy to crack.", m.group(0),
                "Use SHA-256 or better for signatures, and bcrypt, scrypt or Argon2 for passwords."))
            break

    # Python's random module for secrets
    if not re.search(r"\bsecrets\.|SystemRandom", code):
        for m in re.finditer(r"\brandom\.(?:choice|choices|randint|random|randrange|getrandbits|sample)\s*\(", code):
            if _in_comment_line(code, m.start()):
                continue
            if re.search(_SECURITY_WORDS, code[max(0, m.start() - 200):m.end() + 200], re.IGNORECASE):
                findings.append(_code_finding(
                    "py_random_for_secrets", "Predictable Random Numbers Used for a Secret", "medium", "Insecure Randomness",
                    "Python's `random` module is predictable; anyone who sees a few outputs can compute the rest.",
                    "Tokens, passwords or codes generated this way can be guessed.", m.group(0),
                    "Use the `secrets` module (`secrets.token_urlsafe()`, `secrets.choice()`)."))
                break

    # Django / Flask settings
    m = re.search(r"^[ \t]*(?:SECRET_KEY|app\.config\[['\"]SECRET_KEY['\"]\])\s*=\s*['\"]([^'\"\n]{8,})['\"]", code, re.MULTILINE)
    if m and not _placeholder(m.group(1)):
        findings.append(_code_finding(
            "framework_secret_key_hardcoded", "Framework SECRET_KEY Written in the Code", "high", "Hardcoded Secret",
            "The key that signs sessions and tokens is a literal in the source file.",
            "Anyone who can read the code can forge login sessions and signed data.", "SECRET_KEY = " + m.group(1)[:4] + "****",
            "Load it from an environment variable and rotate the value now."))
    m = re.search(r"^[ \t]*ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]", code, re.MULTILINE)
    if m:
        findings.append(_code_finding(
            "django_allowed_hosts_any", "Django Accepts Any Host Header", "medium", "Security Misconfiguration",
            "`ALLOWED_HOSTS = ['*']` disables Django's Host header check.",
            "Attackers can poison password-reset links and caches with a forged Host header.", m.group(0).strip(),
            "List the real domain names."))
    m = re.search(r"^[ \t]*(?:SESSION|CSRF)_COOKIE_SECURE\s*=\s*False", code, re.MULTILINE)
    if m:
        findings.append(_code_finding(
            "django_cookie_not_secure", "Session or CSRF Cookie Sent Over Plain HTTP", "medium", "Security Misconfiguration",
            "The cookie is allowed on unencrypted connections.", "It can be stolen on shared networks.", m.group(0).strip(),
            "Set it to True in production."))

    # CORS that reflects the caller's origin and also allows credentials
    for m, args in _calls(code, r"\bcors"):
        if re.search(r"origin\s*:\s*(?:true|req\.headers?\.origin|req\.header\(['\"]origin['\"]\))", args) \
                and re.search(r"credentials\s*:\s*true", args):
            findings.append(_code_finding(
                "cors_reflect_with_credentials", "CORS Trusts Every Origin and Allows Cookies", "high", "Broken Access Control",
                "The server echoes any caller's Origin back and also allows credentials, so any website can make logged-in requests as your user and read the answers.",
                "A malicious page can read private data from your API using the visitor's session.", "cors(" + args.strip()[:70],
                "Allow only a fixed list of your own origins."))
            break
    if re.search(r"allow_credentials\s*=\s*True", code) and re.search(r"allow_origin_regex\s*=\s*['\"]\.[*+]['\"]", code):
        findings.append(_code_finding(
            "cors_regex_any_with_credentials", "CORS Regex Matches Every Origin and Allows Cookies", "high", "Broken Access Control",
            "`allow_origin_regex='.*'` with credentials lets any website make logged-in requests.",
            "A malicious page can read private data from your API using the visitor's session.", "allow_origin_regex='.*'",
            "List the exact origins you trust."))
    m = re.search(r"Access-Control-Allow-Origin[\"']?\s*[:,\]=]+\s*(?:request|req)\.headers(?:\.get\(|\[|\.)\s*['\"]?origin", code, re.IGNORECASE)
    if m and re.search(r"Access-Control-Allow-Credentials[\"']?\s*[:,\]=]+\s*['\"]?true", code, re.IGNORECASE):
        findings.append(_code_finding(
            "cors_header_reflects_origin", "Response Header Reflects the Request Origin With Credentials", "high", "Broken Access Control",
            "`Access-Control-Allow-Origin` is copied from the request while credentials are allowed.",
            "Any website can read logged-in responses.", m.group(0)[:100], "Compare the origin against a fixed allow-list first."))

    # Machine-learning and LLM-framework switches that run untrusted code or data
    m = re.search(r"\ballow_dangerous_(?:deserialization|code|requests)\s*=\s*True", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "llm_dangerous_flag", "LangChain 'Dangerous' Option Switched On", "high", "Insecure Deserialization",
            f"`{m.group(0)}` removes a safeguard the library added after real remote-code-execution and request-forgery bugs.",
            "A crafted index file, tool input or URL can run code or reach internal services.", m.group(0),
            "Leave it off. Load only data you created yourself and restrict what tools may do."))
    m = re.search(r"\btrust_remote_code\s*=\s*True", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "ml_trust_remote_code", "Model Loading Runs Code From the Model Repository", "high", "Insecure Deserialization",
            "`trust_remote_code=True` downloads and executes Python from the model's repository.",
            "A malicious or later-modified model repository runs arbitrary code on your server.", m.group(0),
            "Remove it, or pin a reviewed revision (`revision=<commit>`) and read the code first."))
    m = re.search(r"\btorch\.load\s*\([^)]*weights_only\s*=\s*False", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "ml_torch_load_unsafe", "torch.load Allows Arbitrary Code in Model Files", "high", "Insecure Deserialization",
            "`weights_only=False` makes torch.load use pickle, which executes code stored in the file.",
            "Loading a model file from anyone else runs their code on your machine.", m.group(0),
            "Use `weights_only=True` or the safetensors format."))

    # Serving the whole project folder, which includes .env and the source
    m = re.search(r"express\.static\(\s*(?:__dirname|process\.cwd\(\)|['\"]\.\/?['\"]|path\.join\(\s*__dirname\s*\))\s*[,)]|"
                  r"StaticFiles\(\s*directory\s*=\s*(?:['\"]\.\/?['\"]|os\.getcwd\(\))|static_folder\s*=\s*['\"]\.['\"]|\bfs\.strict\s*:\s*false", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "static_serves_root", "Web Server Serves the Whole Project Folder", "high", "Sensitive Data Exposure",
            "The static file handler points at the project root instead of a public subfolder, so `.env`, source files and keys are downloadable.",
            "Anyone can request /.env or /server.js and read your secrets and code.", m.group(0)[:100],
            "Serve only a dedicated folder such as `public/`."))

    # A literal string used as the key that signs tokens
    for m, args in _calls(code, r"\bjwt\.(?:sign|encode)"):
        parts, depth, quote, start = [], 0, "", 0
        for i, ch in enumerate(args):
            if quote:
                if ch == quote and args[i - 1] != "\\":
                    quote = ""
            elif ch in "\"'`":
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(args[start:i])
                start = i + 1
        parts.append(args[start:])
        key = parts[1].strip() if len(parts) > 1 else ""
        literal = re.fullmatch(r"""(?:b)?(["'])([^"'$\n]{1,})\1""", key)
        if literal and not _placeholder(literal.group(2)):
            findings.append(_code_finding(
                "jwt_hardcoded_secret", "Token Signing Key Written in the Code", "high", "Hardcoded Secret",
                "The key used to sign tokens is a string literal. Anyone who can read the code can sign their own tokens.",
                "Attackers can forge a login for any user, including admins.", m.group(0) + "(..., " + literal.group(1) + literal.group(2)[:3] + "***" + literal.group(1) + ")",
                "Read the key from an environment variable and rotate it now."))
            break

    # JWT expiry ignored
    m = re.search(r"\bignoreExpiration\s*:\s*true", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "jwt_ignore_expiration", "JWT Expiry Is Ignored", "high", "Broken Authentication",
            "`ignoreExpiration: true` makes expired tokens valid forever.",
            "A stolen or leaked token never stops working.", m.group(0), "Remove the option and issue short-lived tokens with refresh."))

    # The whole environment written to logs
    m = re.search(r"console\.(?:log|info|debug)\(\s*process\.env\s*\)|JSON\.stringify\(\s*process\.env\b|\bprint\(\s*os\.environ\s*\)|logging\.\w+\([^)]*\bos\.environ\s*\)", code)
    if m and not _in_comment_line(code, m.start()):
        findings.append(_code_finding(
            "log_whole_environment", "Entire Environment Written to the Logs", "high", "Sensitive Data Exposure",
            "Every environment variable, including API keys and database passwords, is printed.",
            "Log services and anyone with log access receive your secrets.", m.group(0)[:100], "Log only the specific, non-secret values you need."))

    # JavaScript: code built from variables
    for m, args in _calls(code, r"\bnew Function|\bvm\.(?:runInNewContext|runInThisContext|runInContext)|\bnew vm\.Script"):
        if not re.fullmatch(r"\s*(?:(?:'[^'$]*'|\"[^\"$]*\"|`[^`$]*`)\s*,?\s*)*", args):
            findings.append(_code_finding(
                "js_dynamic_code", "Code Built From Variables and Executed", "high", "Code Injection",
                "`new Function(...)` or `vm.run*` is given a string that includes a variable, so attacker-controlled text becomes executable code.",
                "Remote code execution on the server or in the visitor's browser.", m.group(0) + "(" + args.strip()[:60],
                "Do not build code from input. Use a data format such as JSON and a fixed function."))
            break
    return findings
