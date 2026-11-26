"""
Our trained code model, used as an EXPERIMENTAL hint.

It did not pass its test: it wrongly flagged 16.5% of clean functions. So its
output is only ever an "info" hint marked experimental and suspected, a few per
scan, and a pointer for the AI review to what is worth reading.

Two ways to run it:
- In this process, from a local copy of the model files (the normal case on a
  server that has enough memory).
- On someone else's computer, reachable through MODEL_SERVICE_URL (a tunnel
  address) with MODEL_SERVICE_TOKEN as a shared secret. Code is then sent over
  that connection to be scored; nothing else about the scan is sent. This
  mode is for running the model for free on your own PC while the website
  itself stays on a small, paid-for server. If the PC is off or unreachable,
  this returns "unavailable" quickly; it never blocks or fails a scan.

Nothing in a scan depends on either mode being available.
"""
import ast
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List

import httpx

from utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_DIR = Path(__file__).resolve().parent.parent.parent / "ai" / "models" / "code-model"
MIN_CHARS, MAX_CHARS = 60, 2_000      # the range it was trained on
MAX_FUNCTIONS = 80                    # keeps a scan quick on a CPU
MAX_HINTS = 5
PYTHON = (".py",)
JAVASCRIPT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

REMOTE_MAX_FILES = 20
REMOTE_MAX_FILE_CHARS = 50_000
_EMPTY = {"status": "unavailable", "findings": [], "flagged": [], "functions_checked": 0, "functions_skipped": 0}

_lock = threading.Lock()
_loaded: dict = {}

_JS_START = re.compile(
    r"^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\b[^\n{]*\{"          # function f() {
    r"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\([^\n]*\)|\w+)\s*(?::[^=\n]+)?=>\s*\{"
    r"|^[ \t]*(?:app|router)\.(?:get|post|put|delete|patch|use)\([^\n]*\{"
    r"|^[ \t]*(?:public\s+|private\s+|static\s+|async\s+)*(?!if\b|for\b|while\b|switch\b|catch\b)\w+\s*\([^\n]*\)\s*(?::[^{\n]+)?\{",
    re.M)


def _closing_brace(code: str, start: int) -> int:
    """Index just after the brace matching the one at `start`, skipping strings and comments."""
    depth, i, end = 0, start, len(code)
    while i < end:
        char = code[i]
        if char in "\"'`":
            i += 1
            while i < end and code[i] != char:
                i += 2 if code[i] == "\\" else 1
        elif code.startswith("//", i):
            i = code.find("\n", i) if "\n" in code[i:] else end
        elif code.startswith("/*", i):
            i = code.find("*/", i + 2) + 1 or end
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def functions_in(path: str, code: str) -> List[Dict[str, Any]]:
    """[{file, first, last, code}] for functions of a size the model understands."""
    found = []
    lower = path.lower()
    if lower.endswith(PYTHON):
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError):
            return []
        lines = code.splitlines()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((node.lineno, node.end_lineno, "\n".join(lines[node.lineno - 1:node.end_lineno])))
    elif lower.endswith(JAVASCRIPT):
        covered = 0
        for match in _JS_START.finditer(code):
            if match.start() < covered:
                continue  # already inside an earlier function
            stop = _closing_brace(code, match.end() - 1)
            if stop < 0:
                continue
            text = code[match.start():stop]
            if len(text) > MAX_CHARS:
                continue  # look for smaller functions inside it instead
            first = code.count("\n", 0, match.start()) + 1
            found.append((first, first + text.count("\n"), text))
            covered = stop
    return [{"file": path, "first": first, "last": last, "code": text}
            for first, last, text in found if MIN_CHARS <= len(text) <= MAX_CHARS]


def model_dir() -> Path:
    return Path(os.getenv("CODE_MODEL_PATH") or DEFAULT_DIR)


def _load():
    """(torch, tokenizer, model, threshold, max_length), or None if it cannot run."""
    if os.getenv("CODE_MODEL_ENABLED", "1") == "0":
        return None
    folder = model_dir()
    with _lock:
        key = str(folder)
        if key not in _loaded:
            if not (folder / "vibe.json").is_file():
                return None
            try:
                import torch
                from transformers import AutoModelForSequenceClassification, AutoTokenizer

                settings = json.loads((folder / "vibe.json").read_text(encoding="utf-8"))
                tokenizer = AutoTokenizer.from_pretrained(folder, local_files_only=True)
                model = AutoModelForSequenceClassification.from_pretrained(folder, local_files_only=True)
                model.eval()
                _loaded[key] = (torch, tokenizer, model, float(settings["threshold"]),
                                int(settings.get("max_length", 384)))
            except Exception as e:  # missing libraries or a damaged model must not break scans
                logger.warning(f"Code model not available: {type(e).__name__}: {e}")
                return None
        return _loaded[key]


def score(texts: List[str]) -> List[float]:
    torch, tokenizer, model, _, max_length = _load()
    scores = []
    with _lock, torch.no_grad():
        for start in range(0, len(texts), 8):
            inputs = tokenizer(texts[start:start + 8], truncation=True, max_length=max_length,
                               padding=True, return_tensors="pt")
            scores.extend(torch.softmax(model(**inputs).logits, dim=-1)[:, 1].tolist())
    return scores


def _remote_url() -> str:
    return os.getenv("MODEL_SERVICE_URL", "").strip()


def _review_remote(files: Dict[str, str], url: str) -> Dict[str, Any]:
    """Ask another computer's model_service.py to score these functions."""
    token = os.getenv("MODEL_SERVICE_TOKEN", "").strip()
    if not token:
        logger.warning("MODEL_SERVICE_URL is set but MODEL_SERVICE_TOKEN is not; the model hint is skipped")
        return dict(_EMPTY)

    payload = {"files": {name: text[:REMOTE_MAX_FILE_CHARS]
                        for name, text in list(files.items())[:REMOTE_MAX_FILES]}}
    timeout = httpx.Timeout(connect=3.0, read=float(os.getenv("MODEL_SERVICE_TIMEOUT", "6")),
                            write=5.0, pool=5.0)
    try:
        with httpx.Client(timeout=timeout) as client:
            res = client.post(url.rstrip("/") + "/score", json=payload,
                              headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as e:
        # The normal case is the computer being off or asleep: quiet and not an error
        logger.info(f"Model service on your computer was not reachable: {type(e).__name__}: {e}")
        return dict(_EMPTY)
    if res.status_code != 200:
        logger.warning(f"Model service on your computer returned HTTP {res.status_code}: {res.text[:200]}")
        return {**_EMPTY, "status": "failed"}
    try:
        data = res.json()
        findings = data["findings"]
        flagged = data["flagged"]
        status = data.get("status", "ok")
    except (ValueError, KeyError, TypeError):
        logger.warning("Model service on your computer sent an answer that could not be read")
        return {**_EMPTY, "status": "failed"}
    return {"status": status, "findings": findings, "flagged": flagged,
            "functions_checked": len(flagged), "functions_skipped": 0}


def review(files: Dict[str, str]) -> Dict[str, Any]:
    """
    status: ok, unavailable, nothing_to_review or failed.
    findings: at most MAX_HINTS experimental hints. flagged: every function over the line.
    """
    url = _remote_url()
    if url:
        return _review_remote(files, url)
    return _review_local(files)


def _review_local(files: Dict[str, str]) -> Dict[str, Any]:
    result = {"status": "ok", "findings": [], "flagged": [], "functions_checked": 0, "functions_skipped": 0}
    loaded = _load()
    if not loaded:
        return {**result, "status": "unavailable"}
    functions = [f for path, code in files.items() for f in functions_in(path, code)]
    if not functions:
        return {**result, "status": "nothing_to_review"}
    result["functions_skipped"] = max(len(functions) - MAX_FUNCTIONS, 0)
    functions = functions[:MAX_FUNCTIONS]
    try:
        scores = score([f["code"] for f in functions])
    except Exception as e:
        logger.warning(f"Code model failed: {type(e).__name__}: {e}")
        return {**result, "status": "failed"}
    result["functions_checked"] = len(functions)
    threshold = loaded[3]
    result["flagged"] = sorted(
        ({**f, "score": s} for f, s in zip(functions, scores) if s >= threshold), key=lambda f: -f["score"])
    for f in result["flagged"][:MAX_HINTS]:
        first_line = f["code"].strip().splitlines()[0][:160]
        result["findings"].append({
            "id": f"model_hint:{f['file']}:{f['first']}",
            "name": f"[Experimental model] Worth a second look: {f['file']} line {f['first']}",
            "severity": "info",
            "category": "Experimental model hint",
            "technical": "This function resembles functions that later needed a security fix. "
                         "The model does not know what is wrong, and is often mistaken.",
            "business": "A pointer for manual review, not a confirmed or even likely vulnerability.",
            "evidence": f"{f['file']}:{f['first']}: {first_line}",
            "file": f["file"],
        })
    return result
