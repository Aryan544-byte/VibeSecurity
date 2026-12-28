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

import git_scope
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

    return _scan_content(file_path, content)


def _scan_content(file_path: Path, content: str) -> List[Dict[str, Any]]:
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
    meta: Dict[str, Any],
) -> Tuple[List[Tuple[str, Path]], bool]:
    self_repo = _is_vibesecurity_repo(root)

    if changed_only:
        selection = git_scope.select(root)
        if selection is None:
            meta["fallback"] = "Range unavailable. Checked full eligible snapshot."
        else:
            base, head, changed = selection
            meta.update(base=base, head=head, changed_paths=len(changed))
            # Changed files come from git diff (already tracked), so avoid walking
            # all ignored untracked files (node_modules/venv) to keep pre-push <1s.
            collected: List[Tuple[str, Path]] = []
            for rel in changed:
                p = root / rel
                if p.is_symlink() or not p.is_file():
                    meta.setdefault("skipped", []).append(rel)
                    continue
                if _is_excluded(rel, p, exclude_set, self_repo):
                    meta["excluded_paths"] = meta.get("excluded_paths", 0) + 1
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
            if p.is_symlink() or rel in ignored_untracked or _is_excluded(rel, p, exclude_set, self_repo):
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
                unresolved += 1
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            found, loose = parse_manifest(rel, text)
            unresolved += loose
            for pkg in found:
                package_map.setdefault(pkg, rel)
            if rel.rsplit("/", 1)[-1] == "package-lock.json":
                lock_findings.extend(_normalize_finding(f, rel) for f in scan_lockfile_registries(rel, text))
        except (OSError, ValueError, TypeError, AttributeError):
            unresolved += 1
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
        meta["dependencies_unchecked"] += dep_res.get("skipped", 0)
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
        meta["eligible"] = 1
        if target_path.stat().st_size > MAX_SCAN_BYTES:
            meta["skipped"] = [target_path.name]
            return [], 0, meta
        findings = scan_file(target_path)
        if run_opengrep and target_path.suffix.lower() in CODE_EXTENSIONS and not is_example_or_fixture(target_path):
            txt = target_path.read_text(encoding="utf-8", errors="ignore")
            deep = opengrep_analyze_files({str(target_path): txt})
            meta["opengrep_status"] = deep.get("status", "unavailable")
            meta["deep_skipped"] = int(str(target_path) not in deep.get("analysed", set()))
            if deep.get("status") == "ok" and not meta["deep_skipped"]:
                findings = [f for f in findings if not opengrep_superseded(f)]
                findings.extend(_normalize_finding(f, str(target_path)) for f in deep.get("findings", []))
        elif run_opengrep:
            meta["opengrep_status"] = "not_applicable"
        if run_deps and target_path.name in MANIFESTS:
            dep_findings, dep_meta = _run_dependencies_scan(target_path.parent, [(target_path.name, target_path)], True)
            findings.extend(dep_findings)
            meta.update(dep_meta)
        return _deduplicate(findings), 1, meta

    entries, used_changed_mode = _collect_repo_files(target_path, exclude_set, changed_only, meta)
    meta["changed_mode"] = used_changed_mode

    per_file_findings: Dict[str, List[Dict[str, Any]]] = {}
    code_sources: Dict[str, str] = {}
    total_files = 0
    meta["eligible"] = len(entries)
    for rel, path in entries:
        if path.stat().st_size > MAX_SCAN_BYTES:
            meta.setdefault("skipped", []).append(rel)
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            meta.setdefault("skipped", []).append(rel)
            continue
        total_files += 1
        file_findings = _scan_content(path, content)
        for f in file_findings:
            f["file"] = rel
        if file_findings:
            per_file_findings[rel] = file_findings

        if (
            run_opengrep
            and path.suffix.lower() in CODE_EXTENSIONS
            and not is_example_or_fixture(path)
        ):
            code_sources[rel] = content

    if run_opengrep and not code_sources:
        meta["opengrep_status"] = "not_applicable"
    all_findings: List[Dict[str, Any]] = []
    analysed_files: Set[str] = set()
    if run_opengrep and code_sources:
        deep = opengrep_analyze_files(code_sources)
        meta["opengrep_status"] = deep.get("status", "unavailable")
        if deep.get("status") == "ok":
            analysed_files = deep.get("analysed", set())
            meta["deep_skipped"] = len(set(code_sources) - set(analysed_files))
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
    if report.get("decision") == "review":
        status_badge = "REVIEW REQUIRED"
    lines = [
        f"## 🛡️ VibeSecurity Audit — {status_badge}",
        "",
        f"Decision: {report.get('decision', report['status'])} · revision {report.get('revision')} · base {report.get('base_revision')}",
        f"Scope: {report.get('scan_mode', 'full')} · eligible {meta.get('eligible', 1)} · skipped {len(meta.get('skipped', []))}",
        meta.get("fallback", ""),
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
        lines.append("✅ No findings from completed checks.")
    try:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def validate_push(root: Path, threshold: str) -> None:
    """Read Git's pre-push stdin. Never scan edits outside the outgoing snapshots."""
    self_repo = _is_vibesecurity_repo(root)
    for base, head in git_scope.push_ranges(root, sys.stdin):
        versions = git_scope.versions(root, base, head)
        eligible = {entry: current for entry, current in versions.items()
                    if not _is_excluded(entry[0], Path(entry[0]), set(), self_repo)}
        findings = []
        skipped = []
        for entry, content in git_scope.blobs(root, eligible, MAX_SCAN_BYTES):
            name, oid = entry
            if content is None:
                skipped.append(name)
                continue
            if eligible[entry]:
                findings.extend(_scan_content(Path(name), content))
            elif not is_example_or_fixture(Path(name)) and Path(name).name not in LOCKFILE_NAMES:
                for item in scan_for_secrets(content, name):
                    findings.append(_normalize_finding(item, name + " (earlier revision)"))
        print(f"VibeSecurity offline | {head[:12]} | {sum(eligible.values())} current files, "
              f"{len(eligible)-sum(eligible.values())} earlier versions (secrets only), "
              f"{len(versions)-len(eligible)} excluded, {len(skipped)} oversized. "
              "Online dependencies, Opengrep and alerts skipped.")
        for item in findings:
            print(f"{item['severity'].upper()} {item['file']}:{item['line']} {item['id']}")
        counts = [sum(item["severity"] == level for item in findings) for level in ("critical", "high", "medium", "low")]
        if any(Path(name).suffix.lower() in CODE_EXTENSIONS or is_real_env_file(name) for name in skipped):
            sys.exit("Incomplete offline check: oversized source or environment file. Review before pushing.")
        if _will_fail(*counts, threshold):
            sys.exit("Push blocked by the local security check.")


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

    import shlex
    if pre_push_file.exists() and "VibeSecurity automated pre-push" not in pre_push_file.read_text(encoding="utf8"):
        sys.exit("Existing non-VibeSecurity pre-push hook left untouched.")
    hook_content = (
        "#!/bin/sh\n"
        "# VibeSecurity automated pre-push security validator\n"
        f"exec {shlex.quote(py_exe)} {shlex.quote(cli_path)} . --pre-push --offline --fail-on high\n"
    )
    try:
        pre_push_file.write_bytes(hook_content.encode("utf-8"))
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
            threat = f"No critical or high findings in selected checks ({total_files} files)"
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
        print(f"[Realtime Sync] Could not send alert: {e}", file=sys.stderr)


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

    parser.add_argument("--offline", action="store_true", help="Disable remote checks, alerts and external engines")
    parser.add_argument("--pre-push", action="store_true", help="Read outgoing commit ranges from Git (offline)")
    parser.add_argument("--require-opengrep", action="store_true", help="Fail if eligible source could not be analyzed")
    args = parser.parse_args()
    if args.offline or args.pre_push:
        args.no_deps = args.no_opengrep = True
    if args.no_opengrep and args.require_opengrep:
        parser.error("Cannot require Opengrep while disabling it")
    if args.install_hook:
        install_git_hook()
        return

    target_path = Path(args.path).resolve()
    if not target_path.exists():
        print(f"{RED}Error: Target path '{args.path}' does not exist.{RESET}", file=sys.stderr)
        sys.exit(2)

    if args.pre_push:
        try:
            validate_push(target_path, args.fail_on)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            sys.exit(f"Cannot validate outgoing revision. Push stopped. {exc}")
        return

    changed_only = bool(args.changed_only or args.scan_mode == "changed")
    exclude_set = {x.strip() for x in args.exclude.split(",") if x.strip()} if args.exclude else set()

    if not args.json:
        if args.offline:
            print("Offline: remote dependencies, Opengrep and dashboard alerts disabled.")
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
    if not meta.get("head"):
        try:
            meta["head"] = git_scope.revision(target_path if target_path.is_dir() else target_path.parent, "HEAD")
        except (OSError, subprocess.SubprocessError):
            pass
    incomplete = args.require_opengrep and (meta["opengrep_status"] not in ("ok", "not_applicable")
                                             or meta.get("deep_skipped", 0) > 0
                                             or any(Path(f).suffix.lower() in CODE_EXTENSIONS for f in meta.get("skipped", [])))
    will_fail = will_fail or incomplete
    review = bool(critical_count or high_count or meta.get("skipped") or meta.get("deep_skipped") or meta.get("dependencies_unchecked")
                  or meta["dependency_check"] in ("partial", "failed")
                  or meta["opengrep_status"] in ("failed", "unavailable") or medium_count or not total_files)
    report_data = {
        "decision": "blocked" if will_fail else "review" if review else "selected_checks_passed",
        "revision": meta.get("head"), "base_revision": meta.get("base"),
        "coverage": {k: meta[k] for k in ("fallback", "eligible", "changed_paths", "excluded_paths", "skipped", "deep_skipped", "dependencies_unchecked") if k in meta},
        "exclusions": sorted(exclude_set),
        "offline": args.offline,
        "alerts_configured": bool(not args.offline and os.getenv("VIBESECURITY_ALERT_URL") and os.getenv("VIBESECURITY_ALERT_TOKEN")),
        "required_check_incomplete": incomplete,
        "fail_on": args.fail_on,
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

    if incomplete:
        print("Required analysis incomplete. Check engine availability and skipped source files.", file=sys.stderr)
    if not args.offline and not incomplete and (critical_count or high_count or not review):
        notify_realtime_stream(critical_count, high_count, findings, total_files)
    if args.json:
        print(json.dumps(report_data, indent=2))
        if incomplete:
            sys.exit(2)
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
            f"{GREEN}✅ No findings from the selected checks across {total_files} files and "
            f"{meta.get('dependencies_checked', 0)} dependencies (Opengrep: {meta.get('opengrep_status')}).{RESET}\n"
        )

    print("Decision:", report_data["decision"], "| Coverage:", report_data["coverage"])
    if incomplete:
        sys.exit(2)
    _check_exit(critical_count, high_count, medium_count, args.fail_on, low_count)


if __name__ == "__main__":
    main()
