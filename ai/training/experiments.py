"""
Try several training setups, choose the best on VALIDATION data, and only then
score that one on the test data. Safe to stop and run again.

Choosing by the test score would make the final number meaningless, so the test
data is never looked at while choosing. The pass mark in evaluate.py is unchanged.
"""
import collections
import json
import shutil

from common import DATA, RUNS, log, write_json
from prepare_data import split_for
from prepare_v2 import PER_PROJECT, fingerprint, make_pairs, read_rows

V2 = DATA / "v2"
MORE = DATA / "v2more"
COMMON = ["--batch", "4", "--accumulate", "4", "--epochs", "8", "--lr", "3e-5",
          "--weight-decay", "0.05", "--save-every", "50"]

# Version 2 barely lowered its training loss, so each of these lets it learn more
EXPERIMENTS = {
    "exp-a-train-more-layers": ["--data", "v2", "--freeze-layers", "4"],
    "exp-b-compare-pairs": ["--data", "v2", "--freeze-layers", "4", "--pair-loss", "1.0"],
    "exp-c-more-examples": ["--data", "v2more", "--freeze-layers", "4", "--pair-loss", "1.0"],
    "exp-d-start-from-v1": ["--data", "v2more", "--freeze-layers", "4", "--pair-loss", "1.0",
                            "--init", str(RUNS / "codebert-v1" / "best")],
}


def build_more_examples(rows, source=V2, out=MORE, level=(20, 3_000)) -> dict:
    """
    A larger TRAINING set from looser size limits. Validation and test stay exactly
    as they were, and nothing from them is allowed into training.
    """
    held_out = {}
    for name in ("val", "test"):
        with open(source / f"{name}.jsonl", encoding="utf-8") as fh:
            held_out[name] = [json.loads(line) for line in fh]
    seen = {fingerprint(r["code"], r["language"]) for part in held_out.values() for r in part}
    held_repos = {r["repo"] for part in held_out.values() for r in part}

    pairs = make_pairs(rows, collections.Counter(), *level)
    by_repo = collections.defaultdict(list)
    for pair in pairs:
        if split_for(pair["repo"]) != "train" or pair["repo"] in held_repos:
            continue
        if any(fingerprint(pair[k], pair["language"]) in seen for k in ("flawed", "fixed")):
            continue
        by_repo[pair["repo"]].append(pair)

    out.mkdir(parents=True, exist_ok=True)
    count = 0
    tmp = out / "train.jsonl.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for repo in sorted(by_repo):
            group = sorted(by_repo[repo], key=lambda p: fingerprint(p["flawed"], p["language"]))
            for pair in group[:PER_PROJECT["train"]]:
                for label, key in ((1, "flawed"), (0, "fixed")):
                    fh.write(json.dumps({"code": pair[key], "label": label, "pair": f"more-{count}",
                                         "language": pair["language"], "repo": repo, "cwe": pair["cwe"]}) + "\n")
                count += 1
    tmp.replace(out / "train.jsonl")
    for name in ("val", "test"):
        shutil.copy(source / f"{name}.jsonl", out / f"{name}.jsonl")
    return {"train_pairs": count, "projects": len(by_repo)}


def best_validation(run) -> dict:
    """The round that was saved as the best model of a run."""
    with open(run / "metrics.jsonl", encoding="utf-8") as fh:
        rounds = [json.loads(line) for line in fh]
    return max(rounds, key=lambda r: r["pair_accuracy"])


def choose(results: dict) -> str:
    """Highest pair accuracy plus ranking score on validation data."""
    return max(sorted(results), key=lambda n: results[n]["pair_accuracy"] + results[n]["average_precision"])


def main() -> None:
    import evaluate
    import train

    if not (V2 / "train.jsonl").exists():
        raise SystemExit("Run prepare_v2.bat first")
    if not (MORE / "train.jsonl").exists():
        db = DATA / "cvefixes_v2.db"
        if not db.exists():
            raise SystemExit(f"{db} is missing. It is needed to build the larger training set.")
        log("Building a larger training set")
        log(f"Larger training set: {build_more_examples(list(read_rows(db)))}")

    results = {}
    for number, (name, options) in enumerate(EXPERIMENTS.items(), 1):
        run = RUNS / name
        if "--init" in options and not (RUNS / "codebert-v1" / "best").exists():
            log(f"Skipping {name}: the version 1 model is not there")
            continue
        if not (run / "done.json").exists():
            log(f"=== Experiment {number} of {len(EXPERIMENTS)}: {name}")
            train.main(["--name", name, *COMMON, *options])
            write_json(run / "done.json", best_validation(run))
            for checkpoint in run.glob("step-*"):  # the best model is kept; free the disk
                shutil.rmtree(checkpoint, ignore_errors=True)
        results[name] = json.loads((run / "done.json").read_text(encoding="utf-8"))

    log("Validation results (guessing is 0.50 for both):")
    for name, result in results.items():
        log(f"  {name:28} pair accuracy {result['pair_accuracy']:.3f} | ranking {result['average_precision']:.3f}")
    winner = choose(results)
    log(f"Chosen on validation data: {winner}. Testing it now.")
    write_json(RUNS / "experiments.json", {"validation": results, "chosen": winner})
    evaluate.main(["--name", winner, "--data", "v2"])


if __name__ == "__main__":
    main()
