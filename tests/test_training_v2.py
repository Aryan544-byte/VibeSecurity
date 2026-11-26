"""Version 2 cleaning and training rules, on made-up data."""
import collections
import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent / "ai" / "training"))

import prepare_v2 as v2  # noqa: E402

OLD = "def get(uid):\n    query = 'select * from users where id=' + uid\n    return db.execute(query).fetchall()\n"
NEW = "def get(uid):\n    query = 'select * from users where id=?'\n    return db.execute(query, (uid,)).fetchall()\n"


def rows(old=OLD, new=NEW, key=1, name="get", commit="c1", path="app/db.py", repo="https://x/repo"):
    common = ("python", path, commit, repo, "CWE-89")
    return [(f"f{key}", name, "True", old, *common), (f"f{key}", name, "False", new, *common)]


def pairs_of(data):
    audit = collections.Counter()
    return v2.make_pairs(data, audit), audit


def test_a_real_fix_becomes_one_pair():
    pairs, _ = pairs_of(rows())
    assert len(pairs) == 1 and pairs[0]["flawed"] == OLD and pairs[0]["fixed"] == NEW


@pytest.mark.parametrize("change,reason", [
    (dict(new=OLD.replace("def get(uid):", "def get(uid):  # look up")), "rejected_only_comments_or_spacing_changed"),
    (dict(new=OLD.replace("    query", "        query")), "rejected_only_comments_or_spacing_changed"),
    (dict(old=OLD + "    v = '1.2.3'\n", new=OLD + "    v = '1.2.4'\n"), "rejected_only_version_number_changed"),
    (dict(path="vendor/lib/db.py"), "rejected_vendor_test_or_generated_path"),
    (dict(path="tests/test_db.py"), "rejected_vendor_test_or_generated_path"),
    (dict(path="static/app.min.js"), "rejected_vendor_test_or_generated_path"),
    (dict(old="x=1;" * 200), "rejected_compressed_code"),
    (dict(old=OLD + "    pass\n" * 400), "rejected_too_short_or_too_long"),
])
def test_untrustworthy_pairs_are_rejected(change, reason):
    pairs, audit = pairs_of(rows(**change))
    assert pairs == [] and audit[reason] == 1


def test_a_function_without_both_versions_is_not_used():
    pairs, audit = pairs_of(rows()[:1])
    assert pairs == [] and audit["rejected_no_clear_before_and_after"] == 1


def test_a_sprawling_commit_is_not_trusted():
    data = []
    for i in range(v2.LEVELS[0][0] + 1):
        data += rows(old=OLD.replace("get", f"get{i}"), new=NEW.replace("get", f"get{i}"), key=i, name=f"g{i}")
    pairs, audit = pairs_of(data)
    assert pairs == [] and audit["rejected_commit_changed_too_many_functions"] == len(data) // 2


def test_the_same_code_never_carries_both_labels():
    pairs, audit = pairs_of(rows() + rows(old=NEW, new=OLD, key=2, commit="c2"))
    assert pairs == [] and audit["rejected_same_code_with_both_labels"] == 2


def test_comment_markers_inside_strings_are_kept():
    assert "http://a" in v2.strip_comments("const u = 'http://a'; // note", "javascript")
    assert "note" not in v2.strip_comments("const u = 'http://a'; // note", "javascript")
    assert "#x" in v2.strip_comments("a = '#x'  # y", "python")


def test_splits_are_checked_for_leaks_and_outputs_are_paired(tmp_path, monkeypatch):
    monkeypatch.setattr(v2, "MIN_PAIRS", {"train": 0, "val": 0, "test": 0})
    pair = {"flawed": OLD, "fixed": NEW, "language": "python", "repo": "r", "commit": "c", "cwe": "", "file": "a.py"}
    assert v2.check_splits({"train": [pair], "val": [], "test": []}) == []
    assert any("two splits" in p for p in v2.check_splits({"train": [pair], "val": [], "test": [pair]}))
    report = v2.write_outputs({"train": [pair], "val": [], "test": []}, collections.Counter(), tmp_path)
    lines = (tmp_path / "train.jsonl").read_text().splitlines()
    assert len(lines) == 2 and report["problems"] == [] and (tmp_path / "audit_examples.txt").exists()


def test_too_little_data_stops_the_run():
    assert any("only 0 pairs" in p for p in v2.check_splits({"train": [], "val": [], "test": []}))


def test_threshold_respects_the_false_alarm_limit():
    train = pytest.importorskip("train", reason="run with ai/training/venv")
    scores = [i / 100 for i in range(100)] + [0.95, 0.5]
    labels = [0] * 100 + [1, 1]
    threshold = train.pick_threshold(scores, labels, 0.10)
    assert train.metrics_at(scores, labels, threshold)["false_alarm_rate"] <= 0.10
    assert train.metrics_at(scores, labels, threshold)["recall"] == 0.5
    assert train.pick_threshold([0.5] * 10, [0] * 10, 0.1) > 0.5  # all equal: flag none, not all


def test_pairs_stay_together_and_pair_accuracy():
    train = pytest.importorskip("train", reason="run with ai/training/venv")
    data = [{"pair": i // 2, "label": 1 - i % 2} for i in range(40)]
    order = train.epoch_order(data, 3)
    assert sorted(order) == list(range(40)) and order == train.epoch_order(data, 3)
    assert all(data[order[i]]["pair"] == data[order[i + 1]]["pair"] for i in range(0, 40, 2))
    assert train.pair_accuracy([0.9, 0.1, 0.2, 0.8], data[:4]) == 0.5


def test_the_pass_mark_rejects_version_one():
    evaluate = pytest.importorskip("evaluate", reason="run with ai/training/venv")
    version_one = {"average_precision": 0.3424, "recall": 0.89, "false_alarm_rate": 0.83}
    assert evaluate.verdict(version_one, 0.31)["passed"] is False
    good = {"average_precision": 0.68, "pair_accuracy": 0.7, "recall": 0.3, "false_alarm_rate": 0.1}
    assert evaluate.verdict(good, 0.5)["passed"] is True


def test_only_upper_layers_train():
    train = pytest.importorskip("train", reason="run with ai/training/venv")
    transformers = pytest.importorskip("transformers")
    config = transformers.RobertaConfig(vocab_size=100, hidden_size=16, num_hidden_layers=4,
                                        num_attention_heads=2, intermediate_size=32)
    model = transformers.RobertaForSequenceClassification(config)
    assert train.freeze_lower_layers(model, 3) == 3
    trainable = {n for n, p in model.named_parameters() if p.requires_grad}
    assert any(n.startswith("classifier") for n in trainable)
    assert any("layer.3." in n for n in trainable) and not any("layer.0." in n for n in trainable)


def sql(value):
    return "'" + value.replace("'", "''") + "'"


def test_from_sql_dump_to_training_files(tmp_path, monkeypatch):
    """The whole route the real file takes: dump, database, query, pairs, files."""
    import prepare_data

    monkeypatch.setattr(v2, "MIN_PAIRS", {"train": 0, "val": 0, "test": 0})
    schema = """CREATE TABLE IF NOT EXISTS "fixes" ("cve_id" TEXT, "hash" TEXT, "repo_url" TEXT);
CREATE TABLE IF NOT EXISTS "file_change" ("file_change_id" TEXT, "hash" TEXT, "filename" TEXT,
  "code_before" TEXT, "programming_language" TEXT);
CREATE TABLE IF NOT EXISTS "method_change" ("method_change_id" TEXT, "file_change_id" TEXT, "name" TEXT,
  "code" TEXT, "before_change" TEXT);
CREATE TABLE IF NOT EXISTS "cwe_classification" ("cve_id" TEXT, "cwe_id" TEXT);
"""
    inserts = [
        "INSERT INTO fixes VALUES('CVE-1','h1','https://x/repo');",
        "INSERT INTO fixes VALUES('CVE-2','h1','https://x/repo');",
        "INSERT INTO file_change VALUES('f1','h1','db.py','whole file','Python');",
        "INSERT INTO file_change VALUES('f2','h1','a.c','whole file','C');",
        f"INSERT INTO method_change VALUES('m1','f1','get',{sql(OLD)},'True');",
        f"INSERT INTO method_change VALUES('m2','f1','get',{sql(NEW)},'False');",
        f"INSERT INTO method_change VALUES('m3','f2','main',{sql(OLD)},'True');",
        "INSERT INTO cwe_classification VALUES('CVE-1','CWE-89');",
        "INSERT INTO cwe_classification VALUES('CVE-2','NVD-CWE-noinfo');",
    ]
    db = tmp_path / "v2.db"
    dump = schema + chr(10).join(inserts) + chr(10)
    prepare_data.extract(dump.splitlines(keepends=True), db, v2.COLUMNS, v2.EXTRACT_CHARS)
    audit = collections.Counter()
    pairs = v2.make_pairs(v2.read_rows(db), audit)
    # two advisories for one commit must not duplicate the functions
    assert len(pairs) == 1 and pairs[0]["cwe"] == "CWE-89" and audit["functions_read"] == 2
    report = v2.write_outputs(v2.split_pairs(pairs, audit), audit, tmp_path / "out")
    assert sum(s["pairs"] for s in report["splits"].values()) == 1


def test_a_fix_the_model_cannot_see_is_rejected():
    long_head = "def f(x):\n" + "    y = x\n" * 130
    pairs, audit = pairs_of(rows(old=long_head + "    return eval(y)\n", new=long_head + "    return int(y)\n"))
    assert pairs == [] and audit["rejected_change_beyond_what_the_model_reads"] == 1


def many_fixes(per_commit, commits):
    data = []
    for c in range(commits):
        for i in range(per_commit):
            name = f"g{c}_{i}"
            data += rows(old=OLD.replace("get", name), new=NEW.replace("get", name), key=name, name=name,
                         commit=f"c{c}", repo=f"https://x/{c}")
    return data


def test_rules_loosen_only_when_there_is_too_little_data(monkeypatch):
    monkeypatch.setattr(v2, "MIN_PAIRS", {"train": 1, "val": 0, "test": 0})
    _, audit, tried = v2.clean_at_strictest_level(many_fixes(per_commit=2, commits=20))
    assert audit["level_used"] == 1 and len(tried) == 1
    # eight functions per commit: only the second level accepts them
    splits, audit, tried = v2.clean_at_strictest_level(many_fixes(per_commit=8, commits=20))
    assert audit["level_used"] == 2 and splits["train"]
    # cosmetic changes stay rejected however loose the level
    cosmetic = rows(new=OLD + "    # note\n")
    splits, _, tried = v2.clean_at_strictest_level(cosmetic)
    assert len(tried) == len(v2.LEVELS) and not any(splits.values())

