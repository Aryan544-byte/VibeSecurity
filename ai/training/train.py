"""
Fine-tune a small code model to rank functions by how likely they are flawed.

Safe to stop at any time (Ctrl+C once, or even power loss): run it again and it
continues from the last checkpoint.
"""
import argparse
import json
import os
import random
import shutil
import signal
from pathlib import Path

import torch

from common import DATA, RUNS, keep_awake, log, write_json

BASE_MODEL = "microsoft/codebert-base"
STOPPED = 3  # exit code after a requested stop; train.bat skips testing


def load_jsonl(path: Path, limit: int = 0) -> list:
    with open(path, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh]
    if limit and len(rows) > limit:
        rows = random.Random(0).sample(rows, limit)
    return rows


def make_batch(rows, tokenizer, max_length, device):
    encoded = tokenizer(
        [r["code"] for r in rows], truncation=True, max_length=max_length,
        padding=True, return_tensors="pt",
    )
    labels = torch.tensor([r["label"] for r in rows], dtype=torch.long)
    return {k: v.to(device) for k, v in encoded.items()}, labels.to(device)


def metrics_at(scores, labels, threshold: float) -> dict:
    tp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 1)
    fp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 0)
    fn = sum(1 for s, y in zip(scores, labels) if s < threshold and y == 1)
    tn = len(labels) - tp - fp - fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": round(threshold, 2),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_alarm_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


def average_precision(scores, labels) -> float:
    """How well flawed code is ranked above clean code (0 to 1)."""
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    hits, total = 0, 0.0
    for rank, i in enumerate(order, 1):
        if labels[i] == 1:
            hits += 1
            total += hits / rank
    return total / hits if hits else 0.0


@torch.no_grad()
def predict(model, tokenizer, rows, args, device) -> list:
    model.eval()
    scores = []
    for start in range(0, len(rows), args.batch):
        inputs, _ = make_batch(rows[start:start + args.batch], tokenizer, args.max_length, device)
        with torch.autocast(device.type, enabled=device.type == "cuda"):
            logits = model(**inputs).logits
        scores.extend(torch.softmax(logits.float(), dim=-1)[:, 1].tolist())
    model.train()
    return scores


def save_checkpoint(run: Path, model, optimizer, scheduler, scaler, state: dict, keep: int = 2) -> None:
    """Complete the new checkpoint on disk before any old one is removed."""
    name = f"step-{state['step']:08d}"
    tmp = run / f"tmp-{name}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    torch.save({
        "model": model.state_dict(),
        "optimizer": optimizer.state_dict(),
        "scheduler": scheduler.state_dict(),
        "scaler": scaler.state_dict(),
        "rng": torch.get_rng_state(),
        "cuda_rng": torch.cuda.get_rng_state_all() if torch.cuda.is_available() else None,
    }, tmp / "state.pt")
    write_json(tmp / "progress.json", state)
    final = run / name
    shutil.rmtree(final, ignore_errors=True)
    os.replace(tmp, final)
    for old in sorted(run.glob("step-*"))[:-keep]:
        shutil.rmtree(old, ignore_errors=True)


def latest_checkpoint(run: Path):
    complete = [p for p in sorted(run.glob("step-*"))
                if (p / "state.pt").exists() and (p / "progress.json").exists()]
    return complete[-1] if complete else None


def train(model, tokenizer, train_rows, val_rows, args, run: Path, device) -> dict:
    run.mkdir(parents=True, exist_ok=True)
    model.to(device).train()

    batches_per_epoch = len(train_rows) // args.batch
    updates_per_epoch = max(batches_per_epoch // args.accumulate, 1)
    total_updates = updates_per_epoch * args.epochs
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    warmup = max(total_updates // 10, 1)
    scheduler = torch.optim.lr_scheduler.LambdaLR(
        optimizer,
        lambda s: s / warmup if s < warmup else max(0.0, (total_updates - s) / max(total_updates - warmup, 1)),
    )
    scaler = torch.amp.GradScaler(device.type, enabled=device.type == "cuda")

    positives = sum(r["label"] for r in train_rows)
    weights = torch.tensor(
        [len(train_rows) / (2 * max(len(train_rows) - positives, 1)),
         len(train_rows) / (2 * max(positives, 1))], device=device)
    loss_fn = torch.nn.CrossEntropyLoss(weight=weights)

    # step: optimizer updates done. batch: position inside the current epoch.
    state = {"epoch": 0, "batch": 0, "step": 0, "best": -1.0, "samples": len(train_rows),
             "batch_size": args.batch, "accumulate": args.accumulate}
    checkpoint = latest_checkpoint(run)
    if checkpoint:
        saved = json.loads((checkpoint / "progress.json").read_text(encoding="utf-8"))
        for key in ("samples", "batch_size", "accumulate"):
            if saved[key] != state[key]:
                raise SystemExit(
                    f"This run was started with {key}={saved[key]}, now {state[key]}. "
                    "Use the same settings, or a new --name."
                )
        blob = torch.load(checkpoint / "state.pt", map_location=device, weights_only=True)
        model.load_state_dict(blob["model"])
        optimizer.load_state_dict(blob["optimizer"])
        scheduler.load_state_dict(blob["scheduler"])
        scaler.load_state_dict(blob["scaler"])
        torch.set_rng_state(blob["rng"].cpu())
        if blob["cuda_rng"] is not None and torch.cuda.is_available():
            torch.cuda.set_rng_state_all([s.cpu() for s in blob["cuda_rng"]])
        state = saved
        log(f"Resumed from {checkpoint.name}: epoch {state['epoch'] + 1}, batch {state['batch']}")

    stop = {"asked": False}

    def ask_stop(*_):
        stop["asked"] = True
        log("Stop requested: saving a checkpoint, please wait")
        signal.signal(signal.SIGINT, signal.default_int_handler)

    previous_handler = signal.signal(signal.SIGINT, ask_stop)
    try:
        while state["epoch"] < args.epochs:
            order = list(range(len(train_rows)))
            random.Random(args.seed + state["epoch"]).shuffle(order)
            running, count = 0.0, 0
            usable = updates_per_epoch * args.accumulate
            while state["batch"] < usable:
                optimizer.zero_grad(set_to_none=True)
                for _ in range(args.accumulate):
                    first = state["batch"] * args.batch
                    rows = [train_rows[i] for i in order[first:first + args.batch]]
                    inputs, labels = make_batch(rows, tokenizer, args.max_length, device)
                    with torch.autocast(device.type, enabled=device.type == "cuda"):
                        loss = loss_fn(model(**inputs).logits.float(), labels)
                    scaler.scale(loss / args.accumulate).backward()
                    running += loss.item()
                    count += 1
                    state["batch"] += 1
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(optimizer)
                scaler.update()
                scheduler.step()
                state["step"] += 1

                if state["step"] % args.log_every == 0:
                    log(f"epoch {state['epoch'] + 1}/{args.epochs} "
                        f"update {state['step']}/{total_updates} loss {running / count:.4f}")
                    running, count = 0.0, 0
                if stop["asked"]:
                    save_checkpoint(run, model, optimizer, scheduler, scaler, state)
                    log("Saved. Run the same command again to continue.")
                    raise SystemExit(STOPPED)
                if state["step"] % args.save_every == 0:
                    save_checkpoint(run, model, optimizer, scheduler, scaler, state)

            scores = predict(model, tokenizer, val_rows, args, device)
            labels = [r["label"] for r in val_rows]
            # Choose the decision threshold on validation data, never on test data
            best_threshold = max((t / 20 for t in range(1, 20)),
                                 key=lambda t: metrics_at(scores, labels, t)["f1"])
            result = {"epoch": state["epoch"] + 1,
                      "average_precision": round(average_precision(scores, labels), 4),
                      **metrics_at(scores, labels, best_threshold)}
            log(f"Validation: {result}")
            with open(run / "metrics.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(result) + "\n")
            if result["average_precision"] > state["best"]:
                state["best"] = result["average_precision"]
                tmp = run / "best.tmp"
                shutil.rmtree(tmp, ignore_errors=True)
                model.save_pretrained(tmp)
                tokenizer.save_pretrained(tmp)
                write_json(tmp / "vibe.json", {**result, "max_length": args.max_length})
                shutil.rmtree(run / "best", ignore_errors=True)
                os.replace(tmp, run / "best")
                log(f"New best model saved to {run / 'best'}")
            state["epoch"] += 1
            state["batch"] = 0
            save_checkpoint(run, model, optimizer, scheduler, scaler, state)
    finally:
        signal.signal(signal.SIGINT, previous_handler)
    return state


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="codebert-v1", help="folder under runs/")
    parser.add_argument("--model", default=BASE_MODEL)
    parser.add_argument("--epochs", type=int, default=5)
    parser.add_argument("--batch", type=int, default=4, help="lower to 2 if the GPU runs out of memory")
    parser.add_argument("--accumulate", type=int, default=8)
    parser.add_argument("--max-length", type=int, default=384, help="tokens per function, at most 512")
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--save-every", type=int, default=100, help="updates between checkpoints")
    parser.add_argument("--log-every", type=int, default=20)
    parser.add_argument("--limit", type=int, default=0, help="use only this many training samples")
    parser.add_argument("--allow-cpu", action="store_true")
    return parser


def main(argv=None) -> None:
    args = build_parser().parse_args(argv)
    if not torch.cuda.is_available() and not args.allow_cpu:
        raise SystemExit("PyTorch cannot see the GPU. Update the NVIDIA driver, or pass --allow-cpu (very slow).")
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    keep_awake()
    torch.manual_seed(args.seed)

    train_rows = load_jsonl(DATA / "train.jsonl", args.limit)
    val_rows = load_jsonl(DATA / "val.jsonl")
    log(f"{len(train_rows):,} training and {len(val_rows):,} validation functions on {device}")

    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2)
    run = RUNS / args.name
    run.mkdir(parents=True, exist_ok=True)
    write_json(run / "settings.json", vars(args))
    try:
        train(model, tokenizer, train_rows, val_rows, args, run, device)
    except torch.cuda.OutOfMemoryError:
        raise SystemExit(
            "GPU out of memory. Close other programs using the GPU, or start a new run with "
            "--name codebert-small --batch 2 --accumulate 16"
        )
    log(f"Training finished. Best model: {run / 'best'}")


if __name__ == "__main__":
    main()
