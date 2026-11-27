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
import time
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


def pair_accuracy(scores, rows):
    """How often the flawed version scores above its own fix. Guessing gives 0.5."""
    pairs: dict = {}
    for score, row in zip(scores, rows):
        if row.get("pair") is not None:
            pairs.setdefault(row["pair"], {})[row["label"]] = score
    complete = [p for p in pairs.values() if len(p) == 2]
    if not complete:
        return None
    wins = sum(1.0 if p[1] > p[0] else 0.5 if p[1] == p[0] else 0.0 for p in complete)
    return round(wins / len(complete), 4)


def pick_threshold(scores, labels, max_false_alarms: float) -> float:
    """
    Catch as much as possible while wrongly flagging at most this share of clean
    code. (Picking the best F1 made version 1 flag nearly everything.)
    """
    clean = sorted((s for s, y in zip(scores, labels) if y == 0), reverse=True)
    if not clean:
        return 0.5
    allowed = int(max_false_alarms * len(clean))
    # just above the first clean score that would be one false alarm too many
    return clean[allowed] + 1e-6


def epoch_order(rows: list, seed: int) -> list:
    """Shuffled sample order. Partners of a pair stay next to each other."""
    groups: dict = {}
    for index, row in enumerate(rows):
        groups.setdefault(row.get("pair", index), []).append(index)
    keys = list(groups)
    random.Random(seed).shuffle(keys)
    return [i for key in keys for i in groups[key]]


def freeze_lower_layers(model, layers: int) -> int:
    """Keep the general code knowledge fixed; train only the top. Returns frozen layers."""
    base = getattr(model, "roberta", None)
    if base is None or layers <= 0:
        return 0
    frozen = [base.embeddings, *base.encoder.layer[:layers]]
    for module in frozen:
        for parameter in module.parameters():
            parameter.requires_grad = False
    return min(layers, len(base.encoder.layer))


def pair_ranking_loss(logits, rows, margin: float = 0.5):
    """Penalise a flawed function that does not score clearly above its own fix."""
    scores = logits[:, 1] - logits[:, 0]
    pairs: dict = {}
    for index, row in enumerate(rows):
        if row.get("pair") is not None:
            pairs.setdefault(row["pair"], {})[row["label"]] = index
    gaps = [torch.relu(margin - (scores[p[1]] - scores[p[0]])) for p in pairs.values() if len(p) == 2]
    return torch.stack(gaps).mean() if gaps else logits.sum() * 0.0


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


def _replace_dir(src: Path, dst: Path) -> None:
    """Windows-safe directory swap (retries briefly if AV/indexer scans freshly written files)."""
    for attempt in range(8):
        try:
            shutil.rmtree(dst, ignore_errors=True)
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == 7:
                raise
            time.sleep(0.3 * (attempt + 1))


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
    _replace_dir(tmp, final)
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
    frozen = freeze_lower_layers(model, args.freeze_layers)
    if frozen:
        log(f"Lower {frozen} layers frozen")
    optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad],
                                  lr=args.lr, weight_decay=args.weight_decay)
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
    state = {"epoch": 0, "batch": 0, "step": 0, "best": -1.0, "best_ap": -1.0, "samples": len(train_rows),
             "batch_size": args.batch, "accumulate": args.accumulate, "freeze": args.freeze_layers,
             "pair_loss": args.pair_loss}
    checkpoint = latest_checkpoint(run)
    if checkpoint:
        saved = json.loads((checkpoint / "progress.json").read_text(encoding="utf-8"))
        for key in ("samples", "batch_size", "accumulate", "freeze", "pair_loss"):
            if saved.get(key, 0) != state[key]:
                raise SystemExit(
                    f"This run was started with {key}={saved.get(key, 0)}, now {state[key]}. "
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
            order = epoch_order(train_rows, args.seed + state["epoch"])
            running, count = 0.0, 0
            usable = updates_per_epoch * args.accumulate
            while state["batch"] < usable:
                optimizer.zero_grad(set_to_none=True)
                for _ in range(args.accumulate):
                    first = state["batch"] * args.batch
                    rows = [train_rows[i] for i in order[first:first + args.batch]]
                    inputs, labels = make_batch(rows, tokenizer, args.max_length, device)
                    with torch.autocast(device.type, enabled=device.type == "cuda"):
                        logits = model(**inputs).logits.float()
                        loss = loss_fn(logits, labels)
                        if args.pair_loss:
                            loss = loss + args.pair_loss * pair_ranking_loss(logits, rows)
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
            threshold = pick_threshold(scores, labels, args.max_false_alarms)
            result = {"epoch": state["epoch"] + 1,
                      "average_precision": round(average_precision(scores, labels), 4),
                      "pair_accuracy": pair_accuracy(scores, val_rows),
                      **metrics_at(scores, labels, threshold), "threshold": round(threshold, 6)}
            log(f"Validation: {result}")
            with open(run / "metrics.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(result) + "\n")
            # With pairs, telling a flaw from its own fix is the sharper test;
            # break ties by average_precision so better-calibrated epochs replace early ties.
            quality = result["pair_accuracy"] if result["pair_accuracy"] is not None else result["average_precision"]
            ap = result["average_precision"]
            if (quality, ap) > (state["best"], state.get("best_ap", -1.0)):
                state["best"] = quality
                state["best_ap"] = ap
                tmp = run / "best.tmp"
                shutil.rmtree(tmp, ignore_errors=True)
                model.save_pretrained(tmp)
                tokenizer.save_pretrained(tmp)
                write_json(tmp / "vibe.json", {**result, "max_length": args.max_length})
                _replace_dir(tmp, run / "best")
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
    parser.add_argument("--data", default="", help="folder under data/ holding the .jsonl files")
    parser.add_argument("--freeze-layers", type=int, default=0, help="lower layers kept fixed (0 to 12)")
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--max-false-alarms", type=float, default=0.10)
    parser.add_argument("--pair-loss", type=float, default=0.0, help="weight of the flawed-above-fixed penalty")
    parser.add_argument("--init", default="", help="start from an earlier saved model instead of --model")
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

    train_rows = load_jsonl(DATA / args.data / "train.jsonl", args.limit)
    val_rows = load_jsonl(DATA / args.data / "val.jsonl")
    log(f"{len(train_rows):,} training and {len(val_rows):,} validation functions on {device}")

    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    source = args.init or args.model
    tokenizer = AutoTokenizer.from_pretrained(source)
    model = AutoModelForSequenceClassification.from_pretrained(source, num_labels=2)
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
