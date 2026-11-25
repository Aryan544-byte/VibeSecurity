"""
Parser-based analysis with the Opengrep engine and our own rules.

The engine is an external program (LGPL-2.1), run as a separate process on a
temporary copy of the files. It reads code; it never runs it.
"""
import json
import os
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
        return {"status": "ok", "findings": []}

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
    return {"status": "ok", "findings": findings}
