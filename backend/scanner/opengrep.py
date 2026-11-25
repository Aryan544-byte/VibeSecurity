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
        findings.append({
            "id": f"{rule}:{path}:{line}",
            "name": meta.get("title", rule),
            "severity": meta.get("severity", "medium"),
            "category": meta.get("cwe", "Code Analysis"),
            "technical": extra.get("message", ""),
            "business": "Found by following the code structure, not just matching text.",
            "evidence": f"{path}:{line}: {lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ''}",
            "file": path,
        })
    # Files the analyser could not read keep the older findings
    unread = {names.get(Path(str(e.get("path", ""))).name) for e in report.get("errors", [])}
    return {"status": "ok", "findings": findings, "analysed": set(wanted) - unread}
