"""
Download CVEfixes and turn it into train / validation / test files.

Dataset: CVEfixes v1.0.8, https://zenodo.org/records/13118970 (data CC BY 4.0,
credit the authors if you ship a model trained on it).

The archive is read as a stream: the full database is never written to disk.
"""
import gzip
import hashlib
import http.client
import io
import json
import re
import shutil
import sqlite3
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from common import DATA, keep_awake, log, write_json

URL = "https://zenodo.org/records/13118970/files/CVEfixes_v1.0.8.zip?download=1"
MD5 = "4586a358977acfa4c60b1a2cdd096221"
ARCHIVE = "CVEfixes_v1.0.8.zip"
LANGUAGES = {"python", "javascript", "typescript"}
MIN_CHARS, MAX_CHARS = 40, 20_000
PER_PROJECT = 200  # most samples one project may add to validation or test
MIN_FREE = 3 * 10 ** 9  # stop before the drive is full

# table -> columns kept (everything else, including whole-file diffs, is dropped)
KEEP = {
    "method_change": ["method_change_id", "file_change_id", "code", "before_change", "name"],
    "file_change": ["file_change_id", "hash", "programming_language"],
    "fixes": ["hash", "repo_url"],
}


# ---------------------------------------------------------------- download

RETRIES = 60           # with the waits below, several hours of an unavailable server
LONGEST_WAIT = 600     # seconds
REPORT_EVERY = 10      # seconds between progress lines


def progress_line(done: int, total, new_bytes: int, seconds: float) -> str:
    """For example: 3.20 of 12.71 GB (25%) | 17.80 MB/s | about 9 min left"""
    speed = new_bytes / max(seconds, 1e-9)
    speed_text = f"{speed / 1e6:.2f} MB/s" if speed >= 1e6 else f"{speed / 1e3:.0f} KB/s"
    if not total:
        return f"{done / 1e9:.2f} GB | {speed_text}"
    left = (total - done) / speed if speed else 0
    if not speed:
        eta = "waiting for data"
    elif left >= 5400:
        eta = f"about {left / 3600:.1f} hours left"
    else:
        eta = f"about {max(round(left / 60), 1)} min left"
    return f"{done / 1e9:.2f} of {total / 1e9:.2f} GB ({done * 100 // total}%) | {speed_text} | {eta}"


def _fetch(part: Path, url: str) -> None:
    """One attempt: append to the partial file from where it ends."""
    done = part.stat().st_size if part.exists() else 0
    request = urllib.request.Request(url, headers={"User-Agent": "VibeSecurity-training"})
    if done:
        request.add_header("Range", f"bytes={done}-")
    log(f"Downloading CVEfixes (about 12.7 GB), starting at {done / 1e9:.2f} GB")
    try:
        response = urllib.request.urlopen(request, timeout=120)
    except urllib.error.HTTPError as e:
        if e.code == 416:  # nothing left to fetch
            return
        raise
    with response:
        if done and response.status != 206:
            done = 0  # server ignored the range: start over
        length = response.headers.get("Content-Length")
        expected = done + int(length) if length else None
        last_time, last_done = time.monotonic(), done
        with open(part, "ab" if done else "wb") as fh:
            # read1 returns what has arrived, so slow connections still report
            while chunk := response.read1(1 << 20):
                fh.write(chunk)
                done += len(chunk)
                now = time.monotonic()
                if now - last_time >= REPORT_EVERY:
                    log("  " + progress_line(done, expected, done - last_done, now - last_time))
                    last_time, last_done = now, done
    if expected and done < expected:
        raise OSError("the connection closed early")


def download(target: Path, url: str = URL, md5: str = MD5) -> None:
    """
    Resumable: running again continues where the last attempt stopped. A busy
    or unavailable server is waited for, not treated as a failure.
    """
    if target.exists():
        return
    part = target.with_suffix(".part")
    failures = 0
    while True:
        before = part.stat().st_size if part.exists() else 0
        try:
            _fetch(part, url)
            break
        except (OSError, http.client.HTTPException) as e:
            code = getattr(e, "code", None)
            if code is not None and code < 500 and code != 429:
                raise  # a wrong address or refused request will not fix itself
            # progress since the last failure starts the count again
            grew = part.exists() and part.stat().st_size > before
            failures = 1 if grew else failures + 1
            if failures > RETRIES:
                raise SystemExit(f"The download server stayed unavailable ({e}). Run again later; "
                                 "what was downloaded is kept.")
            wait = min(30 * failures, LONGEST_WAIT)
            log(f"  Server problem: {e}. Trying again in {wait} seconds (Ctrl+C to stop).")
            time.sleep(wait)

    log("Checking the download")
    digest = hashlib.md5()
    with open(part, "rb") as fh:
        while chunk := fh.read(1 << 22):
            digest.update(chunk)
    if digest.hexdigest() != md5:
        raise SystemExit(
            "Checksum mismatch. If the download was cut short, run again. "
            f"If it keeps failing, delete {part} and run again."
        )
    part.rename(target)


# ---------------------------------------------------------------- SQL dump

def statements(lines):
    """
    Split an SQL dump into statements. Quotes inside strings are doubled, so a
    statement ends at a ';' line end only when the number of quotes is even.
    """
    buffer, odd = [], 0
    for line in lines:
        buffer.append(line)
        odd ^= line.count("'") & 1
        if not odd and line.rstrip().endswith(";"):
            yield "".join(buffer).strip()
            buffer = []


_TARGET = re.compile(r"""^(CREATE TABLE|INSERT INTO)\s+(?:IF NOT EXISTS\s+)?["`\[]?(\w+)""", re.IGNORECASE)


def extract(lines, db_path: Path, keep: dict = None, max_chars: int = MAX_CHARS) -> dict:
    """Copy only the needed columns of the needed tables into a small database."""
    keep = keep or KEEP
    tmp = db_path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    out = sqlite3.connect(tmp)
    scratch = sqlite3.connect(":memory:")
    for table, columns in keep.items():
        out.execute(f"CREATE TABLE {table} ({', '.join(columns)})")
    counts = dict.fromkeys(keep, 0)
    seen = 0
    wanted_files = set()  # ids of Python, JavaScript and TypeScript files

    for statement in statements(lines):
        match = _TARGET.match(statement)
        if not match or match.group(2).lower() not in keep:
            continue
        table = match.group(2).lower()
        # sqlite3 refuses a statement containing a null character
        scratch.execute(statement.replace(chr(0), ""))
        if match.group(1).upper() != "INSERT INTO":
            continue
        columns = keep[table]
        rows = scratch.execute(f"SELECT {', '.join(columns)} FROM {table}").fetchall()
        scratch.execute(f"DELETE FROM {table}")
        if table == "file_change":
            rows = [r for r in rows if str(r[2]).lower() in LANGUAGES]
            wanted_files.update(r[0] for r in rows)
        elif table == "method_change":
            # Drop what could never become a sample, or the database grows past the disk.
            # A dump lists one table after another, file_change before method_change.
            rows = [r for r in rows
                    if r[2] and MIN_CHARS <= len(r[2]) <= max_chars
                    and (not wanted_files or r[1] in wanted_files)]
        out.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(columns))})", rows)
        counts[table] += len(rows)
        seen += 1
        if seen % 10_000 == 0 and shutil.disk_usage(db_path.parent).free < MIN_FREE:
            out.close()
            tmp.unlink(missing_ok=True)
            raise SystemExit(f"Less than {MIN_FREE / 1e9:.0f} GB free on this drive. Free some space and run again.")
        if seen % 100_000 == 0:
            out.commit()
            log(f"  read {seen:,} rows; kept {counts}")

    out.commit()
    out.close()
    scratch.close()
    if not all(counts.values()):
        raise SystemExit(f"The dump did not have the expected tables. Rows found: {counts}")
    tmp.replace(db_path)
    return counts


def extract_from_archive(archive: Path, db_path: Path, keep: dict = None, max_chars: int = MAX_CHARS) -> None:
    with zipfile.ZipFile(archive) as zf:
        members = [n for n in zf.namelist() if n.lower().endswith(".sql.gz")]
        if not members:
            raise SystemExit(f"No .sql.gz in the archive. It contains: {zf.namelist()[:30]}")
        log(f"Reading {members[0]} (this takes a long time)")
        with zf.open(members[0]) as raw, gzip.GzipFile(fileobj=raw) as unzipped:
            text = io.TextIOWrapper(unzipped, encoding="utf-8", errors="replace", newline="")
            log(f"Extracted: {extract(text, db_path, keep, max_chars)}")


# ---------------------------------------------------------------- samples

def _fingerprint(code: str) -> str:
    return hashlib.sha1("".join(code.split()).encode("utf-8", "replace")).hexdigest()


def split_for(repo: str) -> str:
    """A whole project lands in one split, so test code is from unseen projects."""
    bucket = int(hashlib.sha1(repo.encode()).hexdigest(), 16) % 10
    return "test" if bucket == 0 else "val" if bucket == 1 else "train"


def cap_per_project(rows: list, limit: int) -> list:
    """Stop one huge project from deciding a score. The same input gives the same choice."""
    by_repo: dict = {}
    for row in rows:
        by_repo.setdefault(row["repo"], []).append(row)
    kept = []
    for repo in sorted(by_repo):
        kept.extend(sorted(by_repo[repo], key=lambda r: _fingerprint(r["code"]))[:limit])
    return kept


def build_samples(db_path: Path, out_dir: Path) -> dict:
    """
    Label 1: a function as it was before a security fix. Label 0: after the fix.
    These labels are noisy: not every function touched by a fix was flawed.
    """
    db = sqlite3.connect(db_path)
    db.execute("CREATE INDEX IF NOT EXISTS i_file ON file_change (file_change_id)")
    db.execute("CREATE INDEX IF NOT EXISTS i_fix ON fixes (hash)")
    query = """
        SELECT m.code, m.before_change, f.programming_language,
               (SELECT MIN(repo_url) FROM fixes x WHERE x.hash = f.hash)
        FROM method_change m JOIN file_change f ON f.file_change_id = m.file_change_id
    """
    samples = {}
    conflicting = set()
    for code, before, language, repo in db.execute(query):
        if not code or not repo or not (MIN_CHARS <= len(code) <= MAX_CHARS):
            continue
        label = 1 if str(before).strip().lower() in ("true", "1") else 0
        key = _fingerprint(code)
        if key in samples and samples[key]["label"] != label:
            conflicting.add(key)  # same code before and after: unchanged, drop it
        samples.setdefault(key, {"code": code, "label": label, "language": language.lower(), "repo": repo})
    db.close()

    out_dir.mkdir(parents=True, exist_ok=True)
    stats = {name: {"vulnerable": 0, "clean": 0} for name in ("train", "val", "test")}
    splits: dict = {name: [] for name in stats}
    for key in sorted(samples):  # fixed order, so a resumed run sees the same data
        if key not in conflicting:
            splits[split_for(samples[key]["repo"])].append(samples[key])
    for name, rows in splits.items():
        if name != "train":
            rows = cap_per_project(rows, PER_PROJECT)
        tmp = out_dir / f"{name}.jsonl.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for sample in rows:
                fh.write(json.dumps(sample) + "\n")
                stats[name]["vulnerable" if sample["label"] else "clean"] += 1
        tmp.replace(out_dir / f"{name}.jsonl")
    return stats


def main() -> None:
    keep_awake()  # the download and unpacking take hours
    DATA.mkdir(parents=True, exist_ok=True)
    if (DATA / "stats.json").exists():
        log(f"Data already prepared: {(DATA / 'stats.json').read_text()}")
        return
    db_path = DATA / "cvefixes_small.db"
    if not db_path.exists():
        archive = DATA / ARCHIVE
        if not archive.exists() and shutil.disk_usage(DATA).free < 22e9:
            raise SystemExit(f"Need about 22 GB free where {DATA} is. Set VIBE_DATA to a folder on a bigger drive.")
        download(archive)
        extract_from_archive(archive, db_path)
    stats = build_samples(db_path, DATA)
    for split, counts in stats.items():
        if not counts["vulnerable"] or not counts["clean"]:
            raise SystemExit(f"The {split} split lacks one of the two classes: {stats}")
    write_json(DATA / "stats.json", stats)
    log(f"Data ready: {stats}")
    log(f"You may delete {DATA / ARCHIVE} to free 12.7 GB.")


if __name__ == "__main__":
    sys.exit(main())
