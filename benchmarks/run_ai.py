"""
Score the AI review with real calls (uses GROQ_API_KEY from backend/.env and
its usage limits). Only the built-in test snippets are sent.

    backend\\venv\\Scripts\\python benchmarks\\run_ai.py
"""
import asyncio
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "backend")]
load_dotenv(HERE.parent / "backend" / ".env")

import run as bench  # noqa: E402
from scanner.ai_discovery import discover  # noqa: E402

BATCH = 6
PAUSE = 65  # seconds, to stay under the per-minute limit


async def review_cases(cases: list):
    """File names are neutral, so the model cannot read the answer from them."""
    flagged = [False] * len(cases)
    rejected = 0
    for start in range(0, len(cases), BATCH):
        names = {f"module{start + i}{'.py' if c['code'].lstrip().startswith(('def ', 'import ')) else '.js'}": start + i
                 for i, c in enumerate(cases[start:start + BATCH])}
        files = {name: cases[index]["code"] for name, index in names.items()}
        for attempt in range(4):
            result = await discover(files)
            if result["status"] != "rate_limited":
                break
            await asyncio.sleep(PAUSE)
        if result["status"] not in ("ok", "nothing_to_review"):
            raise SystemExit(f"AI review did not run: {result['status']}")
        rejected += result["rejected"]
        for finding in result["findings"]:
            if finding["severity"] in ("high", "medium"):
                flagged[names[finding["file"]]] = True
        print(f"  reviewed {min(start + BATCH, len(cases))}/{len(cases)}", flush=True)
        if start + BATCH < len(cases):
            await asyncio.sleep(PAUSE)
    return flagged, rejected


async def main() -> None:
    sets = {"basic": bench.load_cases(),
            "logic": json.loads((HERE / "logic_cases.json").read_text(encoding="utf-8"))}
    report = {}
    for name, cases in sets.items():
        print(name)
        loop = asyncio.get_running_loop()
        others = await loop.run_in_executor(None, bench.code_scan_find, cases)
        ai, rejected = await review_cases(cases)
        report[name] = {
            "cases": len(cases),
            "ai_alone": bench.score(cases, ai),
            "answers_rejected": rejected,
        }
        if others:
            report[name]["without_ai"] = bench.score(cases, others)
            report[name]["with_ai"] = bench.score(cases, [a or b for a, b in zip(others, ai)])
        await asyncio.sleep(PAUSE)
    text = json.dumps(report, indent=2)
    print(text)
    (HERE / "ai_results.json").write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
