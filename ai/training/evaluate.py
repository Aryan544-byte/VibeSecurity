"""
Score the best model on projects it never saw, and compare with today's rules.
The plan keeps the model only if it finds flaws the rules miss.
"""
import argparse
import json
import logging
import sys
from types import SimpleNamespace

import torch

from common import DATA, HERE, RUNS, log, write_json
from train import average_precision, load_jsonl, metrics_at, pair_accuracy, predict


def rules_flag(code: str) -> bool:
    """Whether the existing code rules report something serious."""
    from scanner.code_analyzer import analyze_api_route

    skip = {"api_looks_ok", "api_no_auth"}  # about routes, meaningless for one function
    return any(f.get("severity") in ("critical", "high") and f.get("id") not in skip
               for f in analyze_api_route(code))


# Decided before training, so the result cannot be argued into a pass afterwards
PASS_PAIR_ACCURACY = 0.65      # guessing: 0.50
PASS_RANKING_GAIN = 0.12       # average precision above the share of flawed code
PASS_RECALL = 0.25             # flaws caught ...
PASS_FALSE_ALARMS = 0.12       # ... while wrongly flagging at most this much clean code


def verdict(model: dict, share_flawed: float) -> dict:
    checks = {
        "tells_flaw_from_fix": (model.get("pair_accuracy") or 0) >= PASS_PAIR_ACCURACY,
        "ranks_better_than_guessing": model["average_precision"] - share_flawed >= PASS_RANKING_GAIN,
        "catches_enough": model["recall"] >= PASS_RECALL,
        "few_enough_false_alarms": model["false_alarm_rate"] <= PASS_FALSE_ALARMS,
    }
    return {"passed": all(checks.values()), "checks": checks}


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="codebert-v1")
    parser.add_argument("--data", default="")
    args, _ = parser.parse_known_args(argv)  # train.bat passes training options too
    best = RUNS / args.name / "best"
    if not best.exists():
        raise SystemExit(f"No trained model at {best} yet")

    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    chosen = json.loads((best / "vibe.json").read_text(encoding="utf-8"))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(best)
    model = AutoModelForSequenceClassification.from_pretrained(best).to(device)
    rows = load_jsonl(DATA / args.data / "test.jsonl")
    scores = predict(model, tokenizer, rows,
                     SimpleNamespace(batch=8, max_length=chosen["max_length"]), device)
    labels = [r["label"] for r in rows]

    sys.path.insert(0, str(HERE.parent.parent / "backend"))
    logging.disable(logging.CRITICAL)
    by_rules = [rules_flag(r["code"]) for r in rows]
    by_model = [s >= chosen["threshold"] for s in scores]
    flawed = [i for i, y in enumerate(labels) if y == 1]

    report = {
        "test_functions": len(rows),
        "share_flawed": round(len(flawed) / len(rows), 4),
        "model": {**metrics_at(scores, labels, chosen["threshold"]),
                  "average_precision": round(average_precision(scores, labels), 4),
                  "pair_accuracy": pair_accuracy(scores, rows)},
        "rules": metrics_at([1.0 if r else 0.0 for r in by_rules], labels, 0.5),
        "flawed_found_by_model_only": sum(1 for i in flawed if by_model[i] and not by_rules[i]),
        "flawed_found_by_rules_only": sum(1 for i in flawed if by_rules[i] and not by_model[i]),
    }
    report["verdict"] = verdict(report["model"], report["share_flawed"])
    write_json(RUNS / args.name / "test_report.json", report)
    log("Test report: " + json.dumps(report, indent=2))
    log("A model that guesses at random has an average precision close to share_flawed.")
    log("PASSED: worth connecting to the scanner." if report["verdict"]["passed"]
        else "NOT PASSED: do not connect this model to the scanner. Failed: "
        + ", ".join(k for k, ok in report["verdict"]["checks"].items() if not ok))


if __name__ == "__main__":
    main()
