"""
Score the current engines on code with known answers.

    backend\\venv\\Scripts\\python benchmarks\\run.py            show scores
    backend\\venv\\Scripts\\python benchmarks\\run.py --save     also record them as the baseline
    ... --dir PATH   score a folder holding vulnerable/ and clean/ subfolders instead

The built-in cases are a small hand-written smoke test, written by the people
who build the rules. They show regressions, not real-world accuracy.
"""
import argparse
import asyncio
import json
import logging
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "backend")]

from ai import VulnAIEngine  # noqa: E402
from scanner.code_analyzer import analyze_api_route  # noqa: E402
from scanner.opengrep import analyze_files, is_supported_code, superseded  # noqa: E402
from scanner.secret_scanner import scan_for_secrets  # noqa: E402

SERIOUS = {"critical", "high"}


def rules_find(code: str) -> bool:
    found = analyze_api_route(code) + scan_for_secrets(code, "case")
    return any(f.get("severity") in SERIOUS for f in found)


def load_cases(folder: str = "") -> list:
    if not folder:
        return json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    cases = []
    for name, flawed in (("vulnerable", True), ("clean", False)):
        for path in sorted((Path(folder) / name).rglob("*")):
            if path.is_file() and path.suffix in {".js", ".jsx", ".ts", ".tsx", ".py"}:
                cases.append({"id": str(path), "flawed": flawed,
                              "code": path.read_text(encoding="utf-8", errors="replace")})
    if not cases:
        raise SystemExit(f"No code found under {folder}/vulnerable or {folder}/clean")
    return cases


def score(cases: list, flagged: list) -> dict:
    flawed = [f for c, f in zip(cases, flagged) if c["flawed"]]
    clean = [f for c, f in zip(cases, flagged) if not c["flawed"]]
    reports = sum(flagged)
    return {
        "detection_rate": round(sum(flawed) / len(flawed), 3) if flawed else None,
        "false_alarm_rate": round(sum(clean) / len(clean), 3) if clean else None,
        "reports_that_are_wrong": round(sum(clean) / reports, 3) if reports else None,
        "missed": [c["id"] for c, f in zip(cases, flagged) if c["flawed"] and not f],
        "false_alarms": [c["id"] for c, f in zip(cases, flagged) if not c["flawed"] and f],
    }


async def ai_find(cases: list) -> list:
    # A fresh engine, so local learning data does not change the score
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        engine = VulnAIEngine(data_dir=data)
        flagged = []
        for case in cases:
            result = await engine.full_analysis(code=case["code"], scan_type="code")
            flagged.append(any(f.get("severity") in SERIOUS for f in result["findings"]))
        return flagged


def code_scan_find(cases: list):
    """What a pasted-code scan reports: the analyser replaces the older injection findings."""
    flagged = []
    engine_ok = True
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        engine = VulnAIEngine(data_dir=data)
        for case in cases:
            code = case["code"]
            deep = analyze_files({"snippet.ts": code, "snippet.py": code})
            engine_ok = engine_ok and deep["status"] == "ok"
            old = analyze_api_route(code) + scan_for_secrets(code, "case")
            old += asyncio.run(engine.full_analysis(code=code, scan_type="code"))["findings"]
            if deep["status"] == "ok" and is_supported_code(code):
                old = [f for f in old if not superseded(f)]
            flagged.append(any(f.get("severity") in SERIOUS for f in old + deep["findings"]))
    return flagged if engine_ok else None


def evaluate(cases: list) -> dict:
    logging.disable(logging.CRITICAL)
    try:
        by_rules = [rules_find(c["code"]) for c in cases]
        by_ai = asyncio.run(ai_find(cases))
        by_product = code_scan_find(cases)
    finally:
        logging.disable(logging.NOTSET)
    return {
        "cases": len(cases),
        "rules": score(cases, by_rules),
        "ai_engine": score(cases, by_ai),
        "combined": score(cases, [a or b for a, b in zip(by_rules, by_ai)]),
        # None when the Opengrep analyser is not installed
        "code_scan": score(cases, by_product) if by_product else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--dir", default="")
    args = parser.parse_args()
    report = evaluate(load_cases(args.dir))
    print(json.dumps(report, indent=2))
    if args.save and not args.dir:
        (HERE / "baseline.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
