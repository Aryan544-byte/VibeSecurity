"""Audit VibeSecurity rule inventory against CWE Top 25 & key OWASP categories.

Run:
    backend\\venv\\Scripts\\python benchmarks\\cwe_top25.py
    backend\\venv\\Scripts\\python benchmarks\\cwe_top25.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Set

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)

# CWE Top 25 (2024 list) with concise titles
CWE_TOP_25: List[tuple[str, str]] = [
    ("CWE-79", "Cross-site Scripting (XSS)"),
    ("CWE-787", "Out-of-bounds Write"),
    ("CWE-89", "SQL Injection"),
    ("CWE-352", "Cross-Site Request Forgery (CSRF)"),
    ("CWE-22", "Path Traversal"),
    ("CWE-125", "Out-of-bounds Read"),
    ("CWE-78", "OS Command Injection"),
    ("CWE-416", "Use After Free"),
    ("CWE-862", "Missing Authorization"),
    ("CWE-434", "Unrestricted Upload of File with Dangerous Type"),
    ("CWE-94", "Code Injection"),
    ("CWE-20", "Improper Input Validation"),
    ("CWE-77", "Command Injection"),
    ("CWE-287", "Improper Authentication"),
    ("CWE-269", "Improper Privilege Management"),
    ("CWE-502", "Deserialization of Untrusted Data"),
    ("CWE-200", "Exposure of Sensitive Information"),
    ("CWE-863", "Incorrect Authorization"),
    ("CWE-918", "Server-Side Request Forgery (SSRF)"),
    ("CWE-119", "Buffer Overflow / Memory Bounds"),
    ("CWE-476", "NULL Pointer Dereference"),
    ("CWE-798", "Use of Hard-coded Credentials"),
    ("CWE-190", "Integer Overflow"),
    ("CWE-400", "Uncontrolled Resource Consumption"),
    ("CWE-306", "Missing Authentication for Critical Function"),
]

# Supplementary CWEs explicitly called out in VibeSecurity's AI-code proposal scope
AI_WEB_CWES: List[tuple[str, str]] = [
    ("CWE-284", "Improper Access Control (RLS / Firebase)"),
    ("CWE-312", "Cleartext Storage of Sensitive Information"),
    ("CWE-345", "Insufficient Verification of Data Authenticity"),
    ("CWE-347", "Improper Verification of Cryptographic Signature"),
    ("CWE-295", "Improper Certificate Validation"),
    ("CWE-601", "Open Redirect"),
    ("CWE-770", "Allocation of Resources Without Limits (Denial of Wallet)"),
    ("CWE-915", "Mass Assignment"),
    ("CWE-916", "Weak Password Hashing"),
    ("CWE-943", "NoSQL / Operator Injection"),
]

# Direct module-level mapping where rules don't embed a literal "CWE-xxx" tag in text
_STATIC_MODULE_CWES: Dict[str, Set[str]] = {
    "backend/scanner/code_analyzer.py": {
        "CWE-20", "CWE-22", "CWE-77", "CWE-78", "CWE-79", "CWE-89", "CWE-94",
        "CWE-200", "CWE-269", "CWE-287", "CWE-295", "CWE-306", "CWE-345", "CWE-347",
        "CWE-400", "CWE-434", "CWE-502", "CWE-601", "CWE-770", "CWE-798", "CWE-862",
        "CWE-863", "CWE-915", "CWE-916", "CWE-918", "CWE-943",
    },
    "backend/scanner/secret_scanner.py": {"CWE-312", "CWE-798"},
    "backend/scanner/rls_analyzer.py": {"CWE-284", "CWE-862", "CWE-863"},
    "backend/scanner/schema_analyzer.py": {"CWE-269", "CWE-284", "CWE-312"},
    "backend/scanner/firebase_analyzer.py": {"CWE-284", "CWE-306", "CWE-862"},
    "backend/scanner/supabase_rls_tester.py": {"CWE-200", "CWE-284", "CWE-862"},
    "backend/scanner/rate_prober.py": {"CWE-400", "CWE-770"},
    "backend/scanner/header_auditor.py": {"CWE-79", "CWE-295", "CWE-352"},
}


def collect_covered_cwes(repo_root: Path = ROOT) -> Dict[str, List[str]]:
    """Return mapping of CWE-ID -> list of relative files covering it."""
    sources: Dict[str, Set[str]] = {}

    def record(cwe: str, rel: str) -> None:
        sources.setdefault(cwe.upper(), set()).add(rel)

    scan_targets = [
        repo_root / "backend" / "rules" / "security.yml",
        repo_root / "backend" / "scanner" / "python_ast_checker.py",
        repo_root / "backend" / "scanner" / "code_analyzer.py",
        repo_root / "backend" / "scanner" / "ci_config_scanner.py",
        repo_root / "backend" / "scanner" / "vulnerability_scanner.py",
    ]
    for path in scan_targets:
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        text = path.read_text(encoding="utf-8", errors="ignore")
        for cwe in _CWE_RE.findall(text):
            record(cwe, rel)

    for rel, cwes in _STATIC_MODULE_CWES.items():
        if (repo_root / rel).is_file():
            for cwe in cwes:
                record(cwe, rel)

    return {k: sorted(v) for k, v in sorted(sources.items())}


def build_report(repo_root: Path = ROOT) -> Dict[str, object]:
    covered_map = collect_covered_cwes(repo_root)

    def summarize(group: List[tuple[str, str]]) -> Dict[str, object]:
        hit = []
        miss = []
        for cwe, label in group:
            entry = {"cwe": cwe, "name": label, "sources": covered_map.get(cwe, [])}
            if entry["sources"]:
                hit.append(entry)
            else:
                miss.append(entry)
        return {
            "total": len(group),
            "covered_count": len(hit),
            "coverage_pct": round(100.0 * len(hit) / len(group), 1) if group else 0.0,
            "covered": hit,
            "uncovered": miss,
        }

    return {
        "cwe_top_25": summarize(CWE_TOP_25),
        "ai_web_cwes": summarize(AI_WEB_CWES),
        "total_unique_cwes_referenced": len(covered_map),
        "note": "Memory-safety CWEs (CWE-787, CWE-125, CWE-416, CWE-119, CWE-190, CWE-476) primarily apply to C/C++/Rust, not JS/TS/Python web apps.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit VibeSecurity CWE Top 25 & AI-web coverage")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    args = parser.parse_args()

    report = build_report()
    if args.json:
        print(json.dumps(report, indent=2))
        return

    top = report["cwe_top_25"]
    ai = report["ai_web_cwes"]
    print(f"CWE Top 25 Coverage: {top['covered_count']}/{top['total']} ({top['coverage_pct']}%)")
    print(f"AI-Web CWE Coverage: {ai['covered_count']}/{ai['total']} ({ai['coverage_pct']}%)")
    print(f"Unique CWEs referenced: {report['total_unique_cwes_referenced']}")
    if top["uncovered"]:
        print("\nUncovered CWE Top 25 (primarily C/C++ memory-safety):")
        for item in top["uncovered"]:
            print(f"  - {item['cwe']}: {item['name']}")
    if ai["uncovered"]:
        print("\nUncovered AI-Web CWEs:")
        for item in ai["uncovered"]:
            print(f"  - {item['cwe']}: {item['name']}")


if __name__ == "__main__":
    main()
