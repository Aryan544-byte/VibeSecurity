"""
Our trained code model, used as an EXPERIMENTAL hint.

It did not pass its test: it wrongly flagged 16.5% of clean functions. So its
output is only ever an "info" hint marked experimental and suspected, a few per
scan, and a pointer for the AI review to what is worth reading. It runs on this
server; no code leaves it. Nothing in a scan depends on it being available.
"""
import ast
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List

from utils.logger import get_logger

logger = get_logger(__name__)

DEFAULT_DIR = Path(__file__).resolve().parent.parent.parent / "ai" / "models" / "code-model"
MIN_CHARS, MAX_CHARS = 60, 2_000      # the range it was trained on
MAX_FUNCTIONS = 80                    # keeps a scan quick on a CPU
MAX_HINTS = 5
PYTHON = (".py",)
JAVASCRIPT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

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


def review(files: Dict[str, str]) -> Dict[str, Any]:
    """
    status: ok, unavailable, nothing_to_review or failed.
    findings: at most MAX_HINTS experimental hints. flagged: every function over the line.
    """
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
