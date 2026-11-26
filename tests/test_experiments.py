"""The experiment runner's rules, on made-up data."""
import collections
import json
import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent / "ai" / "training"))

import experiments  # noqa: E402
import prepare_v2 as v2  # noqa: E402

OLD = "def get(uid):\n    query = 'select * from users where id=' + uid\n    return db.execute(query).fetchall()\n"
NEW = "def get(uid):\n    query = 'select * from users where id=?'\n    return db.execute(query, (uid,)).fetchall()\n"


def repo_in(split):
    return next(f"https://x/{i}" for i in range(1000) if experiments.split_for(f"https://x/{i}") == split)


def fix(name, repo):
    common = ("python", "app/db.py", name, repo, "CWE-89")
    old, new = OLD.replace("get", name), NEW.replace("get", name)
    return [(name, name, "True", old, *common), (name, name, "False", new, *common)]


def test_more_training_examples_never_include_held_out_code_or_projects(tmp_path):
    source, out = tmp_path / "v2", tmp_path / "more"
    source.mkdir()
    train_repo, test_repo, val_repo = repo_in("train"), repo_in("test"), repo_in("val")
    held = {"code": OLD.replace("get", "copied"), "label": 1, "language": "python", "repo": test_repo}
    (source / "test.jsonl").write_text(json.dumps(held) + "\n")
    (source / "val.jsonl").write_text(json.dumps({**held, "code": "x = 1", "repo": val_repo}) + "\n")
    rows = fix("fresh", train_repo) + fix("copied", train_repo) + fix("other", test_repo)

    info = experiments.build_more_examples(rows, source, out)

    lines = [json.loads(x) for x in (out / "train.jsonl").read_text().splitlines()]
    assert info["train_pairs"] == 1 and {r["repo"] for r in lines} == {train_repo}
    assert all("copied" not in r["code"] for r in lines)
    assert (out / "test.jsonl").read_text() == (source / "test.jsonl").read_text()


def test_the_choice_uses_validation_scores():
    results = {"a": {"pair_accuracy": 0.60, "average_precision": 0.55},
               "b": {"pair_accuracy": 0.68, "average_precision": 0.60},
               "c": {"pair_accuracy": 0.70, "average_precision": 0.50}}
    assert experiments.choose(results) == "b"


def test_every_experiment_uses_options_the_trainer_knows():
    train = pytest.importorskip("train", reason="run with ai/training/venv")
    for name, options in experiments.EXPERIMENTS.items():
        args = train.build_parser().parse_args(["--name", name, *experiments.COMMON, *options])
        assert args.batch % 2 == 0, "pairs must fit in a batch"


def test_pair_loss_rewards_ranking_the_flaw_higher():
    train = pytest.importorskip("train", reason="run with ai/training/venv")
    torch = pytest.importorskip("torch")
    rows = [{"pair": 0, "label": 1}, {"pair": 0, "label": 0}]
    good = torch.tensor([[0.0, 2.0], [2.0, 0.0]])
    bad = torch.tensor([[2.0, 0.0], [0.0, 2.0]])
    assert train.pair_ranking_loss(good, rows) == 0
    assert train.pair_ranking_loss(bad, rows) > 1
    assert train.pair_ranking_loss(good, [{"label": 1}, {"label": 0}]) == 0
