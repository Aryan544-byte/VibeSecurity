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
from train import average_precision, load_jsonl, metrics_at, predict


def rules_flag(code: str) -> bool:
    """Whether the existing code rules report something serious."""
    from scanner.code_analyzer import analyze_api_route

    skip = {"api_looks_ok", "api_no_auth"}  # about routes, meaningless for one function
    return any(f.get("severity") in ("critical", "high") and f.get("id") not in skip
               for f in analyze_api_route(code))


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="codebert-v1")
    args, _ = parser.parse_known_args(argv)  # train.bat passes training options too
    best = RUNS / args.name / "best"
    if not best.exists():
        raise SystemExit(f"No trained model at {best} yet")

    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    chosen = json.loads((best / "vibe.json").read_text(encoding="utf-8"))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(best)
    model = AutoModelForSequenceClassification.from_pretrained(best).to(device)
    rows = load_jsonl(DATA / "test.jsonl")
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
                  "average_precision": round(average_precision(scores, labels), 4)},
        "rules": metrics_at([1.0 if r else 0.0 for r in by_rules], labels, 0.5),
        "flawed_found_by_model_only": sum(1 for i in flawed if by_model[i] and not by_rules[i]),
        "flawed_found_by_rules_only": sum(1 for i in flawed if by_rules[i] and not by_model[i]),
    }
    write_json(RUNS / args.name / "test_report.json", report)
    log("Test report: " + json.dumps(report, indent=2))
    log("A model that guesses at random has an average precision close to share_flawed.")


if __name__ == "__main__":
    main()
