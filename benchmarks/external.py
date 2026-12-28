"""External benchmark suite runner and local pre-push latency verifier.

Supports user-supplied external datasets without bundling copyrighted/large
corpora or fabricating results:
  - owasp   : OWASP Benchmark Project v1.2 (expectedresults-1.2.csv + source folder)
  - juliet  : SATE IV Juliet Test Suite (CWE dirs with *_bad / *_good / goodG2B / goodB2G)
  - formai  : FormAI AI-Generated Dataset (JSON/CSV manifest or folder)
  - jsonl   : Generic JSONL suites (MultiAIGCD, KodCode, The Stack)

Also supports `--perf` to measure actual local pre-push hook runtime against
the <1.0s target.

Examples:
    backend\\venv\\Scripts\\python benchmarks\\external.py --perf
    backend\\venv\\Scripts\\python benchmarks\\external.py --suite owasp --path D:\\datasets\\BenchmarkJava
    backend\\venv\\Scripts\\python benchmarks\\external.py --suite juliet --path D:\\datasets\\juliet-py
    backend\\venv\\Scripts\\python benchmarks\\external.py --suite formai --path D:\\datasets\\formai.json
    backend\\venv\\Scripts\\python benchmarks\\external.py --suite jsonl --name kodcode --path D:\\datasets\\kodcode.jsonl
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from scanner.code_analyzer import analyze_api_route  # noqa: E402
from scanner.opengrep import analyze_files as opengrep_analyze_files, is_supported_code, superseded  # noqa: E402
from scanner.python_ast_checker import analyze_python_ast, filter_regex_false_positives  # noqa: E402
from scanner.secret_scanner import scan_for_secrets  # noqa: E402

SERIOUS = {"critical", "high"}
SUPPORTED_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".c", ".cpp", ".java"}
_CWE_DIR_RE = re.compile(r"(CWE\d+)", re.IGNORECASE)


@dataclass
class BenchmarkCase:
    case_id: str
    code: str
    flawed: Optional[bool]
    filename: str = "sample.py"
    cwe: Optional[str] = None


def _guess_filename(code: str, language: str = "", default_ext: str = ".py") -> str:
    lang = language.lower().strip()
    if lang in ("python", "py"):
        return "sample.py"
    if lang in ("typescript", "ts", "tsx"):
        return "sample.tsx" if "<" in code and "/>" in code else "sample.ts"
    if lang in ("javascript", "js", "jsx", "node"):
        return "sample.js"
    if lang in ("java",):
        return "Sample.java"
    if lang in ("c", "cpp", "c++"):
        return "sample.c"
    stripped = code.lstrip()
    if stripped.startswith(("def ", "import ", "from ", "async def ", "@app.")):
        return "sample.py"
    if any(tok in code for tok in ("const ", "let ", "export ", "require(", "=>")):
        return "sample.js"
    return f"sample{default_ext}"


def load_owasp_benchmark(root: Path, limit: int = 0) -> List[BenchmarkCase]:
    """Load OWASP Benchmark v1.2 cases using expectedresults-*.csv."""
    csv_candidates = sorted(root.glob("expectedresults-*.csv")) + sorted(root.rglob("expectedresults-*.csv"))
    if not csv_candidates:
        raise FileNotFoundError(f"No expectedresults-*.csv found in {root}")
    csv_path = csv_candidates[0]

    file_index: Dict[str, Path] = {}
    for p in root.rglob("*"):
        if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES:
            file_index.setdefault(p.stem, p)

    cases: List[BenchmarkCase] = []
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            row = next(csv.reader([line]))
            if len(row) < 3:
                continue
            test_name, _category, real_vuln = row[0].strip(), row[1].strip(), row[2].strip().lower()
            if real_vuln not in ("true", "false"):
                continue
            src = file_index.get(test_name)
            if not src:
                continue
            cwe_num = row[3].strip() if len(row) >= 4 else ""
            cwe = f"CWE-{cwe_num}" if cwe_num.isdigit() else (cwe_num.upper() or None)
            cases.append(BenchmarkCase(
                case_id=test_name,
                code=src.read_text(encoding="utf-8", errors="replace"),
                flawed=(real_vuln == "true"),
                filename=src.name,
                cwe=cwe,
            ))
            if limit and len(cases) >= limit:
                break
    return cases


def load_juliet_suite(root: Path, limit: int = 0) -> List[BenchmarkCase]:
    """Load SATE IV Juliet Test Suite cases from *_bad/*_good files or functions."""
    cases: List[BenchmarkCase] = []
    for src in sorted(root.rglob("*")):
        if not src.is_file() or src.suffix.lower() not in SUPPORTED_SUFFIXES:
            continue
        stem_low = src.stem.lower()
        cwe_match = _CWE_DIR_RE.search(src.as_posix())
        cwe = cwe_match.group(1).upper().replace("CWE", "CWE-", 1) if cwe_match else None
        text = src.read_text(encoding="utf-8", errors="replace")

        if any(tok in stem_low for tok in ("_bad", "_flawed")):
            flawed: Optional[bool] = True
        elif any(tok in stem_low for tok in ("_good", "goodg2b", "goodb2g", "_clean")):
            flawed = False
        else:
            # Combined Juliet files often keep separate bad() / good() functions
            if "def bad(" in text and "def good(" in text:
                parts = re.split(r"(?=^def\s+(?:bad|good\w*)\s*\()", text, flags=re.MULTILINE)
                for idx, part in enumerate(parts):
                    if part.startswith("def bad("):
                        cases.append(BenchmarkCase(f"{src.stem}:bad", part, True, src.name, cwe))
                    elif part.startswith("def good"):
                        cases.append(BenchmarkCase(f"{src.stem}:good{idx}", part, False, src.name, cwe))
                if limit and len(cases) >= limit:
                    break
                continue
            continue

        cases.append(BenchmarkCase(src.stem, text, flawed, src.name, cwe))
        if limit and len(cases) >= limit:
            break
    return cases


def _parse_flawed_label(record: Dict[str, object]) -> Optional[bool]:
    for key in ("flawed", "vulnerable", "is_vulnerable", "has_vulnerability"):
        if key in record:
            val = record[key]
            if isinstance(val, bool):
                return val
            if isinstance(val, (int, float)):
                return bool(val)
            if isinstance(val, str):
                low = val.strip().lower()
                if low in ("true", "1", "yes", "vulnerable", "bad", "unsafe"):
                    return True
                if low in ("false", "0", "no", "clean", "safe", "good", "benign"):
                    return False
    if "vulnerabilities" in record and isinstance(record["vulnerabilities"], list):
        return len(record["vulnerabilities"]) > 0
    if "label" in record:
        val = record["label"]
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return int(val) == 1
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("vulnerable", "unsafe", "bad", "1", "true"):
                return True
            if low in ("safe", "clean", "good", "benign", "0", "false", "none"):
                return False
    return None


def load_formai_dataset(path: Path, limit: int = 0) -> List[BenchmarkCase]:
    """Load FormAI AI-Generated Dataset from JSON array, JSONL, CSV, or folder."""
    cases: List[BenchmarkCase] = []
    if path.is_dir():
        for src in sorted(path.rglob("*")):
            if not src.is_file() or src.suffix.lower() not in SUPPORTED_SUFFIXES:
                continue
            low = src.as_posix().lower()
            flawed = True if "vulnerable" in low else (False if "clean" in low or "safe" in low else None)
            cases.append(BenchmarkCase(src.stem, src.read_text(encoding="utf-8", errors="replace"), flawed, src.name))
            if limit and len(cases) >= limit:
                break
        return cases

    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for idx, row in enumerate(csv.DictReader(fh)):
                code = row.get("code") or row.get("content") or row.get("source") or ""
                if not code:
                    continue
                fname = row.get("filename") or _guess_filename(code, row.get("language", ""))
                cases.append(BenchmarkCase(
                    case_id=str(row.get("id") or fname or f"formai-{idx}"),
                    code=code,
                    flawed=_parse_flawed_label(row),
                    filename=fname,
                    cwe=row.get("cwe") or None,
                ))
                if limit and len(cases) >= limit:
                    break
        return cases

    raw = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".jsonl":
        records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    else:
        parsed = json.loads(raw)
        records = parsed if isinstance(parsed, list) else parsed.get("samples", parsed.get("data", []))

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            continue
        code = str(rec.get("code") or rec.get("content") or rec.get("source") or "")
        if not code:
            continue
        fname = str(rec.get("filename") or _guess_filename(code, str(rec.get("language") or "")))
        cwe_val = rec.get("cwe")
        cases.append(BenchmarkCase(
            case_id=str(rec.get("id") or rec.get("filename") or f"formai-{idx}"),
            code=code,
            flawed=_parse_flawed_label(rec),
            filename=fname,
            cwe=str(cwe_val) if cwe_val else None,
        ))
        if limit and len(cases) >= limit:
            break
    return cases


def load_jsonl_dataset(path: Path, name: str = "jsonl", limit: int = 0) -> List[BenchmarkCase]:
    """Load MultiAIGCD, KodCode, or The Stack JSONL samples."""
    cases: List[BenchmarkCase] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, line in enumerate(fh):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if not isinstance(rec, dict):
                continue
            code = str(rec.get("code") or rec.get("content") or rec.get("solution") or "")
            if not code:
                continue
            lang = str(rec.get("language") or rec.get("lang") or "")
            fname = str(rec.get("path") or rec.get("filename") or _guess_filename(code, lang))
            cwe_val = rec.get("cwe")
            cases.append(BenchmarkCase(
                case_id=str(rec.get("id") or f"{name}-{idx}"),
                code=code,
                flawed=_parse_flawed_label(rec),
                filename=fname,
                cwe=str(cwe_val) if cwe_val else None,
            ))
            if limit and len(cases) >= limit:
                break
    return cases


def scan_case(case: BenchmarkCase, use_opengrep: bool = False) -> bool:
    """Return True if VibeSecurity flags Critical/High findings on the case."""
    findings = [f for f in analyze_api_route(case.code) if f.get("id") != "api_looks_ok"]
    findings.extend(scan_for_secrets(case.code, case.filename))
    if case.filename.lower().endswith(".py"):
        ast_res = analyze_python_ast(case.code)
        findings = filter_regex_false_positives(findings, ast_res)
        findings.extend(ast_res.get("findings", []))
    if use_opengrep and is_supported_code(case.code):
        deep = opengrep_analyze_files({case.filename: case.code})
        if deep.get("status") == "ok" and case.filename in deep.get("analysed", set()):
            findings = [f for f in findings if not superseded(f)]
            findings.extend(deep.get("findings", []))
    return any(str(f.get("severity", "")).lower() in SERIOUS for f in findings)


def evaluate_cases(cases: Iterable[BenchmarkCase], use_opengrep: bool = False) -> Dict[str, object]:
    """Compute exact TPR, FPR, Youden's Index, precision, recall, F1, and per-CWE stats."""
    case_list = list(cases)
    tp = fp = tn = fn = unlabeled_total = unlabeled_flagged = 0
    per_cwe: Dict[str, Dict[str, int]] = {}
    t0 = time.monotonic()

    for case in case_list:
        flagged = scan_case(case, use_opengrep=use_opengrep)
        if case.flawed is None:
            unlabeled_total += 1
            if flagged:
                unlabeled_flagged += 1
            continue
        if case.flawed and flagged:
            tp += 1
        elif case.flawed and not flagged:
            fn += 1
        elif not case.flawed and flagged:
            fp += 1
        else:
            tn += 1

        if case.cwe:
            bucket = per_cwe.setdefault(case.cwe, {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
            if case.flawed and flagged:
                bucket["tp"] += 1
            elif case.flawed and not flagged:
                bucket["fn"] += 1
            elif not case.flawed and flagged:
                bucket["fp"] += 1
            else:
                bucket["tn"] += 1

    elapsed_s = round(time.monotonic() - t0, 3)
    tpr = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    precision = tp / (tp + fp) if (tp + fp) else None
    youden = (tpr - fpr) if (tpr is not None and fpr is not None) else None
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision and tpr) else None

    def _r(val: Optional[float]) -> Optional[float]:
        return round(val, 4) if val is not None else None

    return {
        "total_cases": len(case_list),
        "labeled_cases": tp + fp + tn + fn,
        "unlabeled_cases": unlabeled_total,
        "unlabeled_flagged": unlabeled_flagged,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "tpr": _r(tpr),
        "fpr": _r(fpr),
        "youden_index": _r(youden),
        "precision": _r(precision),
        "recall": _r(tpr),
        "f1": _r(f1),
        "elapsed_seconds": elapsed_s,
        "per_cwe": per_cwe,
    }


def measure_local_hook_perf(iterations: int = 3) -> Dict[str, object]:
    """Exercise the hook entry point with a real outgoing revision, never push."""
    cli = str(ROOT / "backend" / "cli.py")
    base, head = subprocess.check_output(
        ["git", "rev-parse", "HEAD^", "HEAD"], cwd=ROOT, text=True
    ).splitlines()
    timings_ms: List[float] = []
    for _ in range(iterations):
        start = time.monotonic()
        run = subprocess.run(
            [sys.executable, cli, str(ROOT), "--pre-push", "--offline"],
            input=f"refs/heads/main {head} refs/heads/main {base}\n",
            capture_output=True, text=True, timeout=30, check=True,
        )
        if "current files" not in run.stdout:
            raise RuntimeError("Hook produced no coverage summary")
        timings_ms.append(round((time.monotonic() - start) * 1000, 1))
    avg_ms = round(sum(timings_ms) / len(timings_ms), 1)
    min_ms = min(timings_ms)
    return {
        "iterations": iterations,
        "timings_ms": timings_ms,
        "revision": head,
        "coverage": run.stdout.splitlines()[0],
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "target_ms": 1000.0,
        "meets_target_min": min_ms < 1000.0,
        "meets_target_avg": avg_ms < 1000.0,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VibeSecurity against external benchmark suites or measure CLI latency")
    parser.add_argument("--suite", choices=["owasp", "juliet", "formai", "jsonl"], help="External dataset format")
    parser.add_argument("--path", help="Path to external dataset directory or file")
    parser.add_argument("--name", default="jsonl", help="Dataset label for --suite jsonl (e.g. multiaigcd, kodcode, the-stack)")
    parser.add_argument("--limit", type=int, default=0, help="Optional max number of samples to score (0 = all)")
    parser.add_argument("--opengrep", action="store_true", help="Also run Opengrep AST/taint engine (slower)")
    parser.add_argument("--perf", action="store_true", help="Measure local pre-push hook runtime against <1.0s target")
    parser.add_argument("--output", help="Optional path to save JSON results")
    args = parser.parse_args()

    result: Dict[str, object] = {}
    if args.perf:
        result["local_hook_perf"] = measure_local_hook_perf()

    if args.suite:
        if not args.path:
            parser.error("--path is required when --suite is specified")
        target = Path(args.path)
        if not target.exists():
            raise SystemExit(f"Dataset path not found: {target}")
        if args.suite == "owasp":
            cases = load_owasp_benchmark(target, limit=args.limit)
        elif args.suite == "juliet":
            cases = load_juliet_suite(target, limit=args.limit)
        elif args.suite == "formai":
            cases = load_formai_dataset(target, limit=args.limit)
        else:
            cases = load_jsonl_dataset(target, name=args.name, limit=args.limit)
        result["suite"] = args.name if args.suite == "jsonl" else args.suite
        result["metrics"] = evaluate_cases(cases, use_opengrep=args.opengrep)

    if not result:
        parser.print_help()
        return

    text = json.dumps(result, indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
