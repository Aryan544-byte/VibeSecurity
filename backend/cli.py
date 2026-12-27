#!/usr/bin/env python3
"""
VibeSecurity CLI — Comprehensive CI/CD & Local Security Validator.

Combines SAST (30+ CWE/OWASP rules + Opengrep taint analysis), secret scanning,
Supabase/SQL schema & RLS checks, Firebase rules, environment files, CI/CD &
container hardening, and OSV.dev + CISA KEV dependency vulnerability auditing.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

# Silence background library loggers for clean terminal/JSON output
logging.disable(logging.INFO)
try:
    from loguru import logger as _loguru_logger
    _loguru_logger.remove()
except Exception:
    pass

# Force UTF-8 on Windows terminal to avoid charmap UnicodeEncodeErrors
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from scanner.ci_config_scanner import (  # noqa: E402
    check_gitignore_env_coverage,
    is_example_env_file,
    is_real_env_file,
    scan_ci_and_config_file,
    scan_unicode_backdoor,
)
from scanner.code_analyzer import analyze_api_route  # noqa: E402
from scanner.modern_threats import scan_lockfile_registries  # noqa: E402
from scanner.dependencies import (  # noqa: E402
    MANIFESTS,
    check_packages_sync,
    check_slopsquatting_sync,
    choose_manifests,
    extract_direct_packages,
    offline_exploited_findings,
    parse_manifest,
)
from scanner.env_analyzer import analyze_env_names  # noqa: E402
from scanner.firebase_analyzer import analyze_firebase_rules  # noqa: E402
from scanner.opengrep import (  # noqa: E402
    analyze_files as opengrep_analyze_files,
    superseded as opengrep_superseded,
)
from scanner.python_ast_checker import (  # noqa: E402
    analyze_python_ast,
    filter_regex_false_positives,
)
from scanner.rls_analyzer import analyze_rls_policies  # noqa: E402
from scanner.schema_analyzer import analyze_schema  # noqa: E402
from scanner.secret_scanner import scan_for_secrets  # noqa: E402

# ANSI Colors
RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

CODE_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".py", ".mjs", ".cjs"}
SUPPORTED_EXTENSIONS = CODE_EXTENSIONS  # kept for compatibility
SECRET_SCAN_EXTENSIONS = CODE_EXTENSIONS | {
    ".go", ".rb", ".php", ".java", ".cs", ".rs", ".kt", ".swift",
    ".sh", ".bash", ".ps1", ".json", ".yml", ".yaml", ".toml",
    ".ini", ".cfg", ".conf", ".tf", ".tfvars", ".sql", ".rules", ".xml",
}
LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "composer.lock", "bun.lockb",
}
IGNORE_DIRS = {
    "node_modules", ".git", ".next", "dist", "build", "venv", ".venv",
    "__pycache__", ".turbo", "coverage", ".idea", "vendor",
    "out", ".pytest_cache", "catboost_info", "tools",
}
SELF_REPO_ENGINE_DIRS = {"ai", "tests", "benchmarks"}
SELF_REPO_PREFIXES = ("backend/scanner",)
IGNORE_FILENAMES = {"codeSamples.ts"}
MAX_SCAN_BYTES = 500_000
MAX_MANIFEST_BYTES = 5_000_000

_EXAMPLE_ENV_SAFE_IDS = {
    "env_looks_ok",
    "env_possible_git_commit_risk",
    "env_debug_mode_debug",
    "env_debug_mode_node_env",
    "env_debug_mode_app_env",
    "env_debug_mode_flask_debug",
    "env_debug_mode_django_debug",
    "env_stripe_secret_missing",
    "env_webhook_secret_missing",
    "env_nextauth_secret_missing",
}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CWE_RE = re.compile(r"\b(CWE-\d+)\b", re.IGNORECASE)


def is_example_or_fixture(path: Path) -> bool:
    """Deliberately vulnerable demo or test-harness code, not real app logic."""
    lower_name = path.name.lower()
    if lower_name.startswith(("mock_", "test_")) or path.name in IGNORE_FILENAMES:
        return True
    if any(lower_name.endswith(sfx) for sfx in (".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx")):
        return True
    return False


def _is_vibesecurity_repo(root: Path) -> bool:
    return (
        (root / "backend" / "scanner" / "code_analyzer.py").is_file()
        and (root / "ai" / "vuln_ai_engine.py").is_file()
    )


def _norm_rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_excluded(rel_path: str, path: Path, exclude_set: Set[str], self_repo: bool) -> bool:
    parts = set(Path(rel_path).parts[:-1])
    if parts & IGNORE_DIRS:
        return True
    if self_repo:
        if parts & SELF_REPO_ENGINE_DIRS or any(rel_path == p or rel_path.startswith(p + "/") for p in SELF_REPO_PREFIXES):
            return True
    if path.name in exclude_set or bool(parts & exclude_set):
        return True
    for ex in exclude_set:
        ex_norm = ex.replace("\\", "/").strip("/")
        if ex_norm and (rel_path == ex_norm or rel_path.startswith(ex_norm + "/")):
            return True
    return False


def _git_ignored_untracked(root: Path) -> Set[str]:
    """Return relative paths ignored by .gitignore and not tracked in git."""
    try:
        inside = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=5,
        )
        if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
            return set()
        out = subprocess.check_output(
            ["git", "-C", str(root), "ls-files", "-z", "--others", "--ignored", "--exclude-standard"],
            stderr=subprocess.DEVNULL, timeout=10,
        )
        return {p.decode("utf-8", "replace").replace("\\", "/") for p in out.split(b"\x00") if p}
    except Exception:
        return set()


def _git_changed_files(root: Path) -> Optional[List[str]]:
    """Return changed relative paths for PR CI, unpushed commits, or latest commit."""
    commands = []
    base_ref = os.getenv("GITHUB_BASE_REF", "").strip()
    if base_ref:
        commands.append(["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRT", f"origin/{base_ref}...HEAD"])
        commands.append(["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRT", f"{base_ref}...HEAD"])
    # GitLab CI merge request target branch support
    gl_base = os.getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "").strip()
    if gl_base:
        commands.append(["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRT", f"origin/{gl_base}...HEAD"])
    # Local pre-push: scan every file changed across all unpushed commits ahead of upstream
    commands.append(["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRT", "@{u}...HEAD"])
    commands.append(["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMRT", "HEAD~1..HEAD"])
    commands.append(["git", "-C", str(root), "log", "-1", "--name-only", "--pretty="])

    for cmd in commands:
        try:
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True, timeout=10)
            files = [ln.strip().replace("\\", "/") for ln in out.splitlines() if ln.strip()]
            if files:
                return files
        except Exception:
            continue
    return None


def _extract_cwe(raw: Dict[str, Any]) -> Optional[str]:
    if raw.get("cwe"):
        return str(raw["cwe"]).upper()
    if raw.get("cwe_id"):
        return str(raw["cwe_id"]).upper()
    for field in (raw.get("name"), raw.get("title"), raw.get("technical"), raw.get("technical_detail")):
        if field:
            m = _CWE_RE.search(str(field))
            if m:
                return m.group(1).upper()
    return None


def _normalize_finding(raw: Dict[str, Any], file_path: str, line_default: int = 1) -> Dict[str, Any]:
    fid = str(raw.get("id") or raw.get("pattern_id") or "finding")
    name = str(raw.get("name") or raw.get("title") or "Security Finding")
    severity = str(raw.get("severity") or "medium").lower()
    if severity not in _SEV_RANK:
        severity = "medium"
    line_val = raw.get("line")
    line = int(line_val) if isinstance(line_val, int) and line_val > 0 else line_default
    return {
        "id": fid,
        "name": name,
        "severity": severity,
        "category": str(raw.get("category") or "General"),
        "cwe": _extract_cwe(raw),
        "file": str(raw.get("file") or raw.get("location") or file_path),
        "line": line,
        "technical": str(raw.get("technical") or raw.get("technical_detail") or ""),
        "business": str(raw.get("business") or raw.get("business_impact") or ""),
        "evidence": str(raw.get("evidence") or ""),
        "fix": raw.get("fix") or raw.get("fix_code"),
        "actively_exploited": bool(raw.get("actively_exploited", False)),
    }


def _deduplicate(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    unique: List[Dict[str, Any]] = []
    for f in findings:
        key = (
            f["id"].split(":", 1)[0],
            f["file"].replace("\\", "/"),
            f["line"],
            f["evidence"][:80],
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (not f.get("actively_exploited"), -_SEV_RANK.get(f["severity"], 0), f["file"], f["line"]))
    return unique


def scan_file(file_path: Path) -> List[Dict[str, Any]]:
    """Scan a single source/config/schema/env/rules file with matching rules."""
    try:
        if file_path.stat().st_size > MAX_SCAN_BYTES:
            return []
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    rel = str(file_path)
    lower_name = file_path.name.lower()
    suffix = file_path.suffix.lower()
    raw_findings: List[Dict[str, Any]] = []
    fixture = is_example_or_fixture(file_path)

    if suffix in CODE_EXTENSIONS and not fixture:
        code_findings = [f for f in analyze_api_route(content) if f.get("id") != "api_looks_ok"]
        if suffix == ".py":
            ast_result = analyze_python_ast(content)
            code_findings = filter_regex_false_positives(code_findings, ast_result)
            code_findings.extend(ast_result.get("findings", []))
        raw_findings.extend(code_findings)

    if suffix == ".sql" and not fixture:
        raw_findings.extend(f for f in analyze_schema(content) if f.get("id") != "schema_looks_ok")
        if "create policy" in content.lower():
            raw_findings.extend(f for f in analyze_rls_policies(content) if f.get("id") != "rls_looks_ok")

    if suffix == ".rules" and not fixture:
        raw_findings.extend(f for f in analyze_firebase_rules(content) if f.get("id") != "firebase_looks_ok")

    if is_real_env_file(rel):
        raw_findings.extend(f for f in analyze_env_names(content) if f.get("id") != "env_looks_ok")
    elif is_example_env_file(rel):
        for f in analyze_env_names(content):
            fid = f.get("id", "")
            if fid in _EXAMPLE_ENV_SAFE_IDS or fid.startswith("env_weak_hardcoded_value_"):
                continue
            raw_findings.append(f)

    if (
        (suffix in SECRET_SCAN_EXTENSIONS or is_real_env_file(rel) or is_example_env_file(rel))
        and lower_name not in LOCKFILE_NAMES
        and not fixture
    ):
        raw_findings.extend(scan_for_secrets(content, rel))
        raw_findings.extend(scan_unicode_backdoor(rel, content))

    raw_findings.extend(scan_ci_and_config_file(rel, content))
    accepted = _accepted_rule_ids(content)
    if accepted:
        raw_findings = [f for f in raw_findings if f.get("id") not in accepted]
    return [_normalize_finding(f, rel) for f in raw_findings]


_ACCEPT_MARK = re.compile(r"vibesecurity-ignore(?::[ \t]*([\w\-, \t]+))?")


def _accepted_rule_ids(content: str) -> Set[str]:
    """Rule ids a reviewer has marked as accepted for this file with `vibesecurity-ignore: rule_id`.

    A bare marker with no rule id is ignored on purpose: blanket silencing hides real findings.
    """
    ids: Set[str] = set()
    for m in _ACCEPT_MARK.finditer(content):
        if m.group(1):
            ids.update(t.strip() for t in m.group(1).split(",") if t.strip())
    return ids


def _collect_repo_files(
    root: Path,
    exclude_set: Set[str],
    changed_only: bool,
) -> Tuple[List[Tuple[str, Path]], bool]:
    self_repo = _is_vibesecurity_repo(root)

    if changed_only:
        changed = _git_changed_files(root)
        if changed is not None:
            # Changed files come from git diff (already tracked), so avoid walking
            # all ignored untracked files (node_modules/venv) to keep pre-push <1s.
            collected: List[Tuple[str, Path]] = []
            for rel in changed:
                p = root / rel
                if not p.is_file():
                    continue
                if _is_excluded(rel, p, exclude_set, self_repo):
                    continue
                collected.append((rel, p))
            return collected, True

    ignored_untracked = _git_ignored_untracked(root)
    collected = []
    for dirpath, dirs, files in os.walk(root):
        rel_dir = _norm_rel(Path(dirpath), root)
        pruned = []
        for d in dirs:
            if d in IGNORE_DIRS or d in exclude_set:
                continue
            child_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if self_repo and (d in SELF_REPO_ENGINE_DIRS or child_rel in SELF_REPO_PREFIXES):
                continue
            if any(child_rel == ex.replace("\\", "/").strip("/") for ex in exclude_set):
                continue
            pruned.append(d)
        dirs[:] = pruned

        for fname in files:
            p = Path(dirpath) / fname
            rel = _norm_rel(p, root)
            if rel in ignored_untracked or _is_excluded(rel, p, exclude_set, self_repo):
                continue
            collected.append((rel, p))
    return collected, False


def _run_dependencies_scan(
    root: Path,
    file_entries: Iterable[Tuple[str, Path]],
    run_deps: bool,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    meta = {"dependency_check": "skipped" if not run_deps else "none", "dependencies_checked": 0, "dependencies_unchecked": 0}
    if not run_deps:
        return [], meta

    by_rel = {rel: p for rel, p in file_entries}
    manifests = choose_manifests(list(by_rel.keys()))

    package_map: Dict[Tuple[str, str, str], str] = {}
    lock_findings: List[Dict[str, Any]] = []
    unresolved = 0
    for rel in manifests:
        p = by_rel[rel]
        try:
            if p.stat().st_size > MAX_MANIFEST_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            found, loose = parse_manifest(rel, text)
            unresolved += loose
            for pkg in found:
                package_map.setdefault(pkg, rel)
            if rel.rsplit("/", 1)[-1] == "package-lock.json":
                lock_findings.extend(_normalize_finding(f, rel) for f in scan_lockfile_registries(rel, text))
        except (OSError, ValueError, TypeError, AttributeError):
            continue

    # Collect direct dependencies from all package.json / requirements.txt for slopsquatting verification
    direct_map: Dict[Tuple[str, str], str] = {}
    for rel, p in by_rel.items():
        if rel.rsplit("/", 1)[-1] in ("package.json", "requirements.txt"):
            try:
                if p.stat().st_size <= MAX_MANIFEST_BYTES:
                    for item in extract_direct_packages(rel, p.read_text(encoding="utf-8", errors="ignore")):
                        direct_map.setdefault(item, rel)
            except OSError:
                continue

    meta["dependencies_unchecked"] = unresolved
    findings: List[Dict[str, Any]] = list(lock_findings)

    if package_map:
        dep_res = check_packages_sync(list(package_map.keys()))
        meta["dependencies_checked"] = dep_res.get("checked", 0)
        if dep_res["status"] == "failed":
            meta["dependency_check"] = "failed"
            # OSV could not be reached: still block the actively exploited flaws that can be recognised offline
            for raw in offline_exploited_findings(list(package_map.keys())):
                parts = str(raw["id"]).split(":")
                pkg_name, pkg_ver = parts[2].rsplit("@", 1)
                findings.append(_normalize_finding(raw, package_map.get(("npm", pkg_name, pkg_ver), manifests[0])))
        elif unresolved or dep_res.get("skipped"):
            meta["dependency_check"] = "partial"
        else:
            meta["dependency_check"] = "ok"

        for raw in dep_res.get("findings", []):
            manifest_file = manifests[0]
            parts = str(raw.get("id", "")).split(":")
            if len(parts) >= 3 and "@" in parts[2]:
                pkg_name, pkg_ver = parts[2].rsplit("@", 1)
                eco = parts[1]
                manifest_file = package_map.get((eco, pkg_name, pkg_ver), manifest_file)
            findings.append(_normalize_finding(raw, manifest_file))

    if direct_map:
        slop_res = check_slopsquatting_sync(list(direct_map.keys()))
        for raw in slop_res.get("findings", []):
            parts = str(raw.get("id", "")).split(":")
            manifest_file = direct_map.get((parts[2], parts[3]), next(iter(direct_map.values()))) if len(parts) >= 4 else next(iter(direct_map.values()))
            findings.append(_normalize_finding(raw, manifest_file))

    return findings, meta


def scan_directory(target_dir: Path, exclude_dirs: Optional[Set[str]] = None) -> Tuple[List[Dict[str, Any]], int]:
    """Scan an entire directory with all enabled VibeSecurity engines."""
    findings, total_files, _ = _run_scan(
        target_dir, exclude_set=exclude_dirs or set(), changed_only=False, run_deps=True, run_opengrep=True
    )
    return findings, total_files


def _run_scan(
    target_path: Path,
    exclude_set: Set[str],
    changed_only: bool,
    run_deps: bool,
    run_opengrep: bool,
) -> Tuple[List[Dict[str, Any]], int, Dict[str, Any]]:
    meta: Dict[str, Any] = {
        "changed_mode": False,
        "opengrep_status": "skipped" if not run_opengrep else "unavailable",
        "dependency_check": "skipped" if not run_deps else "none",
        "dependencies_checked": 0,
        "dependencies_unchecked": 0,
    }

    if target_path.is_file():
        findings = scan_file(target_path)
        if run_opengrep and target_path.suffix.lower() in CODE_EXTENSIONS and not is_example_or_fixture(target_path):
            txt = target_path.read_text(encoding="utf-8", errors="ignore")
            deep = opengrep_analyze_files({str(target_path): txt})
            meta["opengrep_status"] = deep.get("status", "unavailable")
            if deep.get("status") == "ok" and str(target_path) in deep.get("analysed", set()):
                findings = [f for f in findings if not opengrep_superseded(f)]
                findings.extend(_normalize_finding(f, str(target_path)) for f in deep.get("findings", []))
        if run_deps and target_path.name in MANIFESTS:
            dep_findings, dep_meta = _run_dependencies_scan(target_path.parent, [(target_path.name, target_path)], True)
            findings.extend(dep_findings)
            meta.update(dep_meta)
        return _deduplicate(findings), 1, meta

    entries, used_changed_mode = _collect_repo_files(target_path, exclude_set, changed_only)
    meta["changed_mode"] = used_changed_mode

    per_file_findings: Dict[str, List[Dict[str, Any]]] = {}
    code_sources: Dict[str, str] = {}
    total_files = 0

    for rel, path in entries:
        total_files += 1
        file_findings = scan_file(path)
        for f in file_findings:
            f["file"] = rel
        if file_findings:
            per_file_findings[rel] = file_findings

        if (
            run_opengrep
            and path.suffix.lower() in CODE_EXTENSIONS
            and not is_example_or_fixture(path)
            and path.stat().st_size <= MAX_SCAN_BYTES
        ):
            try:
                code_sources[rel] = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass

    all_findings: List[Dict[str, Any]] = []
    analysed_files: Set[str] = set()
    if run_opengrep and code_sources:
        deep = opengrep_analyze_files(code_sources)
        meta["opengrep_status"] = deep.get("status", "unavailable")
        if deep.get("status") == "ok":
            analysed_files = deep.get("analysed", set())
            for df in deep.get("findings", []):
                all_findings.append(_normalize_finding(df, df.get("file", "")))

    for rel, items in per_file_findings.items():
        for item in items:
            if rel in analysed_files and opengrep_superseded(item):
                continue
            all_findings.append(item)

    if not used_changed_mode:
        for gf in check_gitignore_env_coverage(target_path, [rel for rel, _ in entries]):
            all_findings.append(_normalize_finding(gf, ".gitignore"))

    dep_findings, dep_meta = _run_dependencies_scan(target_path, entries, run_deps)
    all_findings.extend(dep_findings)
    meta.update(dep_meta)

    return _deduplicate(all_findings), total_files, meta


def _write_sarif(findings: List[Dict[str, Any]], sarif_path: Path) -> None:
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = f["id"].split(":", 1)[0]
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f["name"][:120],
                "shortDescription": {"text": f["name"][:200]},
                "fullDescription": {"text": (f["technical"] or f["name"])[:500]},
                "help": {"text": (f["fix"] or f["business"] or "Review and remediate finding.")[:500]},
                "properties": {"tags": [t for t in ("security", f["category"], f.get("cwe")) if t]},
            }
        sev = f["severity"]
        level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        uri = f["file"].replace("\\", "/").lstrip("./") or "."
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f"{f['name']}: {f['technical'] or f['evidence']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                }
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VibeSecurity",
                    "informationUri": "https://github.com/Aryan544-byte/VibeSecurity",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def _write_github_summary(report: Dict[str, Any], meta: Dict[str, Any]) -> None:
    summary_file = os.getenv("GITHUB_STEP_SUMMARY")
    if not summary_file:
        return
    status_badge = "🔴 BLOCKED" if report["status"] == "failed" else "🟢 PASSED"
    lines = [
        f"## 🛡️ VibeSecurity Audit — {status_badge}",
        "",
        "| Files Scanned | Dependencies Checked | Critical | High | Medium | Low | Opengrep |",
        "|---:|---:|---:|---:|---:|---:|---|",
        f"| {report['total_files_scanned']} | {meta.get('dependencies_checked', 0)} ({meta.get('dependency_check')}) | "
        f"{report['critical']} | {report['high']} | {report['medium']} | {report['low']} | {meta.get('opengrep_status')} |",
        "",
    ]
    top = report["findings"][:20]
    if top:
        lines.extend(["| Severity | Finding | File | Line |", "|---|---|---|---:|"])
        for f in top:
            title = f["name"].replace("|", "\\|")
            fpath = f["file"].replace("|", "\\|")
            lines.append(f"| `{f['severity'].upper()}` | {title} | `{fpath}` | {f['line']} |")
    else:
        lines.append("✅ No security vulnerabilities detected.")
    try:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def install_git_hook() -> None:
    curr = Path.cwd()
    found_git = next((p / ".git" for p in (curr, *curr.parents) if (p / ".git").is_dir()), None)
    if not found_git:
        print(f"{RED}Error: .git directory not found. Please run this inside a git repository.{RESET}")
        sys.exit(1)

    hooks_dir = found_git / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    pre_push_file = hooks_dir / "pre-push"
    cli_path = Path(__file__).resolve().as_posix()
    py_exe = Path(sys.executable).resolve().as_posix()

    hook_content = (
        "#!/bin/sh\n"
        "# VibeSecurity automated pre-push security validator (100% local, offline, <1s target)\n"
        "echo \"\\033[96m\\033[1m🛡️  [VibeSecurity]\\033[0m Scanning changed files before git push...\"\n"
        f"\"{py_exe}\" \"{cli_path}\" . --changed-only --no-deps --no-opengrep --fail-on high\n"
        "STATUS=$?\n"
        "if [ $STATUS -ne 0 ]; then\n"
        "    echo \"\\033[91m\\033[1m❌ [VibeSecurity] Push aborted! Fix security vulnerabilities before pushing.\\033[0m\"\n"
        "    exit 1\n"
        "fi\n"
        "exit 0\n"
    )
    try:
        pre_push_file.write_text(hook_content, encoding="utf-8")
        import stat
        pre_push_file.chmod(pre_push_file.stat().st_mode | stat.S_IEXEC)
        print(f"\n{GREEN}{BOLD}✅ Success! VibeSecurity pre-push hook installed:{RESET} {pre_push_file}")
    except Exception as e:
        print(f"{RED}Error writing git hook: {e}{RESET}")
        sys.exit(1)


def _will_fail(critical: int, high: int, medium: int, low: int, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "critical":
        return critical > 0
    if fail_on == "high":
        return critical > 0 or high > 0
    if fail_on == "medium":
        return critical > 0 or high > 0 or medium > 0
    if fail_on == "low":
        return critical > 0 or high > 0 or medium > 0 or low > 0
    return False


def _check_exit(critical: int, high: int, medium: int, fail_on: str, low: int = 0, quiet: bool = False) -> None:
    if _will_fail(critical, high, medium, low, fail_on):
        if not quiet:
            failing_counts = {
                "critical": critical,
                "high": critical + high,
                "medium": critical + high + medium,
                "low": critical + high + medium + low,
            }
            n = failing_counts.get(fail_on, critical + high)
            print(f"\n{RED}{BOLD}❌ CI/CD PIPELINE BLOCKED:{RESET} Insecure code or configuration detected.")
            print(f"Fix the {n} issue(s) at or above '{fail_on}' severity (or adjust --fail-on) before merging.\n")
        sys.exit(1)
    sys.exit(0)


def notify_realtime_stream(critical_count: int, high_count: int, findings: list, total_files: int) -> None:
    """Report CI/CD push results to the VibeSecurity dashboard when alerting is configured."""
    base = os.getenv("VIBESECURITY_ALERT_URL", "").rstrip("/")
    token = os.getenv("VIBESECURITY_ALERT_TOKEN", "")
    if not base or not token:
        return
    try:
        import time
        is_safe = critical_count == 0 and high_count == 0
        repo = os.getenv("GITHUB_REPOSITORY")
        if not repo:
            try:
                origin_url = subprocess.check_output(
                    ["git", "config", "--get", "remote.origin.url"], stderr=subprocess.DEVNULL, text=True
                ).strip()
                clean_repo = re.sub(r"^(https?://github\.com/|git@github\.com:)", "", origin_url).replace(".git", "").strip()
                repo = clean_repo or "Aryan544-byte/VibeSecurity"
            except Exception:
                repo = "Aryan544-byte/VibeSecurity"

        branch = os.getenv("GITHUB_REF_NAME") or "main"
        committer = os.getenv("GITHUB_ACTOR") or "unknown"
        inc_id = f"PUSH-{int(time.time()) % 10000}" if is_safe else f"INC-{int(time.time()) % 10000}"
        if is_safe:
            threat = f"Clean code push ({total_files} files scanned) — zero critical/high vulnerabilities"
            cwe = None
        else:
            first_f = findings[0] if findings else {}
            cwe = first_f.get("cwe") or "CWE-Security"
            threat = f"{cwe}: {first_f.get('name', 'Vulnerability detected')} in {first_f.get('file', 'code')}"

        incident_payload = {
            "id": inc_id,
            "type": "safe" if is_safe else "malicious",
            "threat": threat[:500],
            "repo": repo[:200],
            "branch": branch[:200],
            "committer": committer[:100],
            "time": "Just now",
            "cwe": cwe[:40] if cwe else None,
        }
        _post_incident(incident_payload, base, token)
    except Exception:
        pass


def _post_incident(incident: dict, base: Optional[str] = None, token: Optional[str] = None) -> None:
    base = (base if base is not None else os.getenv("VIBESECURITY_ALERT_URL", "")).rstrip("/")
    token = token if token is not None else os.getenv("VIBESECURITY_ALERT_TOKEN", "")
    if not base or not token:
        return
    if not base.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        print("[Realtime Sync] VIBESECURITY_ALERT_URL must use https")
        return
    import urllib.request
    request = urllib.request.Request(
        f"{base}/api/v1/alerts/incident",
        data=json.dumps(incident).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Alert-Token": token},
    )
    try:
        urllib.request.urlopen(request, timeout=8)
        print(f"{CYAN}[Realtime Sync] Sent to VibeSecurity Dashboard ({incident['id']}){RESET}")
    except OSError as e:
        print(f"[Realtime Sync] Could not send alert: {e}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="VibeSecurity CLI — Automated Security Validator for AI-Generated & Full-Stack Repos"
    )
    parser.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .)")
    parser.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high",
        help="Minimum severity level that causes CI pipeline to exit with error (default: high)",
    )
    parser.add_argument("--json", action="store_true", help="Output findings as JSON for CI/CD artifacts")
    parser.add_argument("--output", default=None, help="Save JSON report to file path")
    parser.add_argument("--sarif", default=None, help="Save SARIF 2.1.0 report to file path")
    parser.add_argument("--exclude", default="", help="Comma-separated folders, filenames, or relative paths to ignore")
    parser.add_argument("--changed-only", action="store_true", help="Scan only git-changed files")
    parser.add_argument("--scan-mode", choices=["full", "changed"], default="full", help="Scan entire repository or only changed files")
    parser.add_argument("--no-deps", action="store_true", help="Skip OSV.dev + CISA KEV dependency lookup")
    parser.add_argument("--no-opengrep", action="store_true", help="Skip Opengrep AST/taint analysis")
    parser.add_argument("--install-hook", action="store_true", help="Install a local git pre-push hook")

    args = parser.parse_args()
    if args.install_hook:
        install_git_hook()
        return

    target_path = Path(args.path).resolve()
    if not target_path.exists():
        print(f"{RED}Error: Target path '{args.path}' does not exist.{RESET}", file=sys.stderr)
        sys.exit(2)

    changed_only = bool(args.changed_only or args.scan_mode == "changed")
    exclude_set = {x.strip() for x in args.exclude.split(",") if x.strip()} if args.exclude else set()

    if not args.json:
        print(f"\n{BOLD}{CYAN}======================================================{RESET}")
        print(f"{BOLD}{CYAN}🛡️  VIBESECURITY SECURITY VALIDATOR ({'CHANGED' if changed_only else 'FULL'}){RESET}")
        print(f"{CYAN}   Scanning: {target_path}{RESET}")
        print(f"{BOLD}{CYAN}======================================================{RESET}\n")

    findings, total_files, meta = _run_scan(
        target_path,
        exclude_set=exclude_set,
        changed_only=changed_only,
        run_deps=not args.no_deps,
        run_opengrep=not args.no_opengrep,
    )

    critical_count = sum(1 for f in findings if f["severity"] == "critical")
    high_count = sum(1 for f in findings if f["severity"] == "high")
    medium_count = sum(1 for f in findings if f["severity"] == "medium")
    low_count = sum(1 for f in findings if f["severity"] == "low")

    will_fail = _will_fail(critical_count, high_count, medium_count, low_count, args.fail_on)
    report_data = {
        "status": "failed" if will_fail else "passed",
        "scan_mode": "changed" if meta.get("changed_mode") else "full",
        "total_files_scanned": total_files,
        "dependencies_checked": meta.get("dependencies_checked", 0),
        "dependency_check": meta.get("dependency_check", "none"),
        "opengrep_status": meta.get("opengrep_status", "unavailable"),
        "total_vulnerabilities": len(findings),
        "critical": critical_count,
        "high": high_count,
        "medium": medium_count,
        "low": low_count,
        "findings": findings,
    }

    if args.output:
        try:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
            if not args.json:
                print(f"📄 Report saved to: {args.output}")
        except OSError as e:
            print(f"{YELLOW}Warning: Failed to save output file: {e}{RESET}")

    if args.sarif:
        try:
            _write_sarif(findings, Path(args.sarif))
            if not args.json:
                print(f"📑 SARIF report saved to: {args.sarif}")
        except OSError as e:
            print(f"{YELLOW}Warning: Failed to save SARIF file: {e}{RESET}")

    _write_github_summary(report_data, meta)

    if args.json:
        print(json.dumps(report_data, indent=2))
        notify_realtime_stream(critical_count, high_count, findings, total_files)
        _check_exit(critical_count, high_count, medium_count, args.fail_on, low_count, quiet=True)
        return

    if findings:
        print(f"{BOLD}Found {len(findings)} security issues across {total_files} files ({meta.get('dependencies_checked', 0)} deps checked):{RESET}\n")
        for idx, f in enumerate(findings, 1):
            sev = f["severity"].upper()
            color = RED if sev in ("CRITICAL", "HIGH") else YELLOW
            cwe_label = f" ({f['cwe']})" if f.get("cwe") else ""
            print(f"{idx}. {color}[{sev}]{RESET} {BOLD}{f['name']}{cwe_label}{RESET}")
            print(f"   📁 Location: {CYAN}{f['file']}:{f['line']}{RESET}")
            print(f"   🏷️  Category: {f['category']}")
            if f.get("evidence"):
                print(f"   🔍 Evidence: {f['evidence'].strip()}")
            if f.get("fix"):
                first_line = str(f["fix"]).strip().splitlines()[0]
                print(f"   💡 Fix:      {GREEN}{first_line}{RESET}")
            print()
        print("------------------------------------------------------")
        print(
            f"Summary: {RED}{critical_count} Critical{RESET} | {YELLOW}{high_count} High{RESET} | "
            f"{medium_count} Medium | {low_count} Low | {total_files} files | "
            f"{meta.get('dependencies_checked', 0)} deps ({meta.get('dependency_check')}) | Opengrep: {meta.get('opengrep_status')}"
        )
    else:
        print(
            f"{GREEN}✅ Clean! 0 vulnerabilities found across {total_files} files and "
            f"{meta.get('dependencies_checked', 0)} dependencies (Opengrep: {meta.get('opengrep_status')}).{RESET}\n"
        )

    notify_realtime_stream(critical_count, high_count, findings, total_files)
    _check_exit(critical_count, high_count, medium_count, args.fail_on, low_count)


if __name__ == "__main__":
    main()
