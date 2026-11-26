"""
Version 2 data: cleaner labels from the same dataset (CVEfixes).

Version 1 failed because the model saw near-identical code with both labels and
memorised projects. Here a sample exists only as a PAIR: one function before a
security fix (label 1) and the same function after it (label 0), and only when
that pair looks trustworthy. Every rejection is counted in audit.json.
"""
import collections
import hashlib
import json
import re
import shutil
import sqlite3
import sys
from pathlib import Path

from common import DATA, keep_awake, log, write_json
from prepare_data import ARCHIVE, download, extract_from_archive, split_for

OUT = DATA / "v2"

# What to read from the dump for version 2
COLUMNS = {
    "method_change": ["method_change_id", "file_change_id", "code", "before_change", "name"],
    "file_change": ["file_change_id", "hash", "programming_language", "filename"],
    "fixes": ["hash", "repo_url", "cve_id"],
    "cwe_classification": ["cve_id", "cwe_id"],
}

MIN_CHARS = 60
EXTRACT_CHARS = 4_000      # kept in the database, so rules can change without unpacking again
VISIBLE_CHARS = 1_200      # roughly what the model reads; a later change is invisible to it
# (most functions a fix commit may change, longest function). Strictest first; a looser
# level is used only if the stricter one leaves too little data. Only these two quantity
# limits are loosened. The rules about whether a label can be trusted never are.
LEVELS = [(5, 2_000), (10, 2_000), (10, 3_000), (20, 4_000)]
PER_PROJECT = {"train": 150, "val": 60, "test": 60}   # pairs
MIN_PAIRS = {"train": 500, "val": 60, "test": 60}

# Third-party, generated and test code teaches the wrong things
_SKIP_PATH = re.compile(
    r"(\.min\.|[.-]bundle\.|(^|/)(vendor|third_party|node_modules|dist|build|static/lib|assets/js/lib)/|"
    r"(^|/)(tests?|spec|__tests__|examples?|docs?)/|(\.|_)(test|spec)\.|(^|/)test_)", re.IGNORECASE)

# Weakness types that cannot be seen inside one function, or say nothing
_VAGUE_CWE = {"NVD-CWE-noinfo", "NVD-CWE-Other", "CWE-noinfo", "CWE-Other"}


# ---------------------------------------------------------------- cleaning

def strip_comments(code: str, language: str) -> str:
    """Remove comments without touching comment-like text inside strings."""
    if language == "python":
        pattern = r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\')|("(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')|(#[^\n]*)'
        return re.sub(pattern, lambda m: m.group(2) or "", code)
    pattern = r'("(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|(/\*[\s\S]*?\*/|//[^\n]*)'
    return re.sub(pattern, lambda m: m.group(1) or "", code)


def fingerprint(code: str, language: str) -> str:
    """Equal when two pieces of code differ only in comments and spacing."""
    return hashlib.sha1("".join(strip_comments(code, language).split()).encode("utf-8", "replace")).hexdigest()


def looks_generated(code: str) -> bool:
    lines = code.splitlines() or [""]
    return max(map(len, lines)) > 300 or sum(map(len, lines)) / len(lines) > 120


def only_version_changed(before: str, after: str) -> bool:
    """A release bump is not a security fix."""
    def blank(code):
        return re.sub(r"\d+(\.\d+)+", "V", "".join(code.split()))

    return blank(before) == blank(after)


def first_difference(old: str, new: str) -> int:
    for index, (a, b) in enumerate(zip(old, new)):
        if a != b:
            return index
    return min(len(old), len(new))


def make_pairs(rows, audit: collections.Counter, max_per_commit: int = LEVELS[0][0],
               max_chars: int = LEVELS[0][1]) -> list:
    """rows: (file_change_id, name, before_change, code, language, filename, commit, repo, cwe)."""
    groups = collections.defaultdict(lambda: ([], []))  # key -> (after versions, before versions)
    info = {}
    for file_id, name, before, code, language, filename, commit, repo, cwe in rows:
        if not (code and repo and name):
            continue
        audit["functions_read"] += 1
        flag = 1 if str(before).strip().lower() in ("true", "1") else 0
        groups[(file_id, name)][flag].append(code)
        info[(file_id, name)] = (str(language).lower(), str(filename or ""), commit, repo, cwe or "")

    candidates = []
    for key in sorted(groups, key=lambda k: (str(k[0]), str(k[1]))):
        after, before = groups[key]
        language, filename, commit, repo, cwe = info[key]
        if len(after) != 1 or len(before) != 1:
            audit["rejected_no_clear_before_and_after"] += 1
            continue
        old, new = before[0], after[0]
        if _SKIP_PATH.search(filename.replace("\\", "/")):
            audit["rejected_vendor_test_or_generated_path"] += 1
        elif looks_generated(old) or looks_generated(new):
            audit["rejected_compressed_code"] += 1
        elif not (MIN_CHARS <= len(old) <= max_chars and MIN_CHARS <= len(new) <= max_chars):
            audit["rejected_too_short_or_too_long"] += 1
        elif fingerprint(old, language) == fingerprint(new, language):
            audit["rejected_only_comments_or_spacing_changed"] += 1
        elif only_version_changed(old, new):
            audit["rejected_only_version_number_changed"] += 1
        elif first_difference(old, new) > VISIBLE_CHARS:
            audit["rejected_change_beyond_what_the_model_reads"] += 1
        else:
            candidates.append({"flawed": old, "fixed": new, "language": language, "repo": repo,
                               "commit": commit, "cwe": cwe, "file": filename})

    per_commit = collections.Counter(p["commit"] for p in candidates)
    focused = [p for p in candidates if per_commit[p["commit"]] <= max_per_commit]
    audit["rejected_commit_changed_too_many_functions"] += len(candidates) - len(focused)

    # The same code may not appear twice, or with both labels, anywhere
    seen_labels = collections.defaultdict(set)
    for pair in focused:
        seen_labels[fingerprint(pair["flawed"], pair["language"])].add(1)
        seen_labels[fingerprint(pair["fixed"], pair["language"])].add(0)
    used, unique = set(), []
    for pair in focused:
        a, b = (fingerprint(pair[k], pair["language"]) for k in ("flawed", "fixed"))
        if len(seen_labels[a]) > 1 or len(seen_labels[b]) > 1:
            audit["rejected_same_code_with_both_labels"] += 1
        elif a in used or b in used:
            audit["rejected_duplicate"] += 1
        else:
            used.update((a, b))
            unique.append(pair)
    return unique


def split_pairs(pairs: list, audit: collections.Counter) -> dict:
    """Whole projects go to one split; no project may dominate any split."""
    by_repo = collections.defaultdict(list)
    for pair in pairs:
        by_repo[pair["repo"]].append(pair)
    splits = {"train": [], "val": [], "test": []}
    for repo in sorted(by_repo):
        split = split_for(repo)
        group = sorted(by_repo[repo], key=lambda p: fingerprint(p["flawed"], p["language"]))
        kept = group[:PER_PROJECT[split]]
        audit["rejected_over_per_project_limit"] += len(group) - len(kept)
        splits[split].extend(kept)
    return splits


# ---------------------------------------------------------------- audit

def check_splits(splits: dict) -> list:
    """Problems that would make any score untrustworthy."""
    problems = []
    repos, codes = {}, {}
    for name, pairs in splits.items():
        for pair in pairs:
            if repos.setdefault(pair["repo"], name) != name:
                problems.append(f"project in two splits: {pair['repo']}")
            for key in ("flawed", "fixed"):
                mark = fingerprint(pair[key], pair["language"])
                if codes.setdefault(mark, (name, key)) != (name, key):
                    problems.append(f"same code used twice ({name})")
        if len(pairs) < MIN_PAIRS[name]:
            problems.append(f"{name} has only {len(pairs)} pairs, needs {MIN_PAIRS[name]}")
    return problems


def write_outputs(splits: dict, audit: collections.Counter, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    report = {"rejections_and_counts": dict(audit), "splits": {}}
    for name, pairs in splits.items():
        tmp = out / f"{name}.jsonl.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for number, pair in enumerate(pairs):
                for label, key in ((1, "flawed"), (0, "fixed")):
                    fh.write(json.dumps({
                        "code": pair[key], "label": label, "pair": f"{name}-{number}",
                        "language": pair["language"], "repo": pair["repo"], "cwe": pair["cwe"],
                    }) + "\n")
        tmp.replace(out / f"{name}.jsonl")
        report["splits"][name] = {
            "pairs": len(pairs),
            "projects": len({p["repo"] for p in pairs}),
            "languages": dict(collections.Counter(p["language"] for p in pairs)),
            "top_weakness_types": dict(collections.Counter(p["cwe"] or "unknown" for p in pairs).most_common(8)),
        }
    report["problems"] = check_splits(splits)

    # For a person to look through: do these changes look like security fixes?
    sample = sorted(splits["train"], key=lambda p: hashlib.sha1(p["flawed"].encode()).hexdigest())[:15]
    with open(out / "audit_examples.txt", "w", encoding="utf-8") as fh:
        for pair in sample:
            fh.write(f"===== {pair['repo']} | {pair['file']} | {pair['cwe']}\n--- BEFORE (flawed)\n{pair['flawed']}\n"
                     f"--- AFTER (fixed)\n{pair['fixed']}\n\n")
    write_json(out / "audit.json", report)
    return report


def clean_at_strictest_level(rows: list):
    """Return (splits, audit) from the strictest level that yields enough data."""
    tried = []
    for max_per_commit, max_chars in LEVELS:
        audit: collections.Counter = collections.Counter()
        splits = split_pairs(make_pairs(rows, audit, max_per_commit, max_chars), audit)
        tried.append({"max_functions_per_commit": max_per_commit, "max_chars": max_chars,
                      "pairs": {name: len(pairs) for name, pairs in splits.items()}})
        if all(len(splits[name]) >= MIN_PAIRS[name] for name in MIN_PAIRS):
            break
    for name, value in (("level_used", len(tried)), ("max_functions_per_commit", max_per_commit),
                        ("max_chars", max_chars)):
        audit[name] = value
    return splits, audit, tried


# ---------------------------------------------------------------- run

def read_rows(db_path: Path):
    db = sqlite3.connect(db_path)
    for table, column in (("file_change", "file_change_id"), ("fixes", "hash"), ("cwe_classification", "cve_id")):
        db.execute(f"CREATE INDEX IF NOT EXISTS i2_{table} ON {table} ({column})")
    cwes = collections.defaultdict(set)
    for commit, cwe in db.execute(
            "SELECT x.hash, c.cwe_id FROM fixes x JOIN cwe_classification c ON c.cve_id = x.cve_id"):
        if cwe not in _VAGUE_CWE:
            cwes[commit].add(cwe)
    repos = dict(db.execute("SELECT hash, MIN(repo_url) FROM fixes GROUP BY hash"))
    query = """SELECT m.file_change_id, m.name, m.before_change, m.code,
                      f.programming_language, f.filename, f.hash
               FROM method_change m JOIN file_change f ON f.file_change_id = m.file_change_id"""
    for row in db.execute(query):
        commit = row[6]
        yield (*row, repos.get(commit), ",".join(sorted(cwes.get(commit, ()))[:3]))
    db.close()


def main() -> None:
    keep_awake()
    OUT.mkdir(parents=True, exist_ok=True)
    done = OUT / "audit.json"
    if done.exists() and not json.loads(done.read_text(encoding="utf-8"))["problems"]:
        log(f"Version 2 data already prepared. See {done}")
        return
    db_path = DATA / "cvefixes_v2.db"
    if not db_path.exists():
        archive = DATA / ARCHIVE
        if not archive.exists() and shutil.disk_usage(DATA).free < 30e9:
            raise SystemExit(f"Need about 30 GB free where {DATA} is.")
        download(archive)
        extract_from_archive(archive, db_path, COLUMNS, EXTRACT_CHARS)
    log("Cleaning the data")
    splits, audit, tried = clean_at_strictest_level(list(read_rows(db_path)))
    for attempt in tried:
        log(f"Cleaning level {attempt}")
    report = write_outputs(splits, audit, OUT)
    report["levels_tried"] = tried
    write_json(OUT / "audit.json", report)
    log("Audit: " + json.dumps(report, indent=2))
    log(f"Look through {OUT / 'audit_examples.txt'} to see what the model will learn from.")
    if report["problems"]:
        raise SystemExit("The data did not pass its checks, so training was not started: "
                         + "; ".join(report["problems"][:5]))


if __name__ == "__main__":
    sys.exit(main())
