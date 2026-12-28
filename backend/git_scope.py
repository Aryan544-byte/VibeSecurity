"""Resolve CI ranges and read immutable local push snapshots without checkout."""
import json
import os
import re
import subprocess
from pathlib import Path

OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


def git(root, *args, data=None):
    return subprocess.check_output(
        ["git", "-C", str(root), *args], input=data, stderr=subprocess.PIPE,
        timeout=60, env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1"},
    )


def revision(root, ref):
    return git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()


def paths(root, base, head):
    names = git(root, "diff", "-z", "--name-only", "--relative", "--no-renames",
                "--diff-filter=ACMT", base, head, "--")
    return [p.decode("utf8", "surrogateescape") for p in names.split(b"\0") if p]


def select(root):
    """None means full fallback. An empty diff is an actual empty selection."""
    try:
        head = revision(root, "HEAD")
        event = os.getenv("GITHUB_EVENT_NAME", "")
        if event in {"push", "pull_request"}:
            payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf8"))
            if event == "push":
                base = payload["before"]
                if head != payload["after"] or not OID.fullmatch(base) or not int(base, 16):
                    return None
            else:
                base = payload["pull_request"]["base"]["sha"]
                if not OID.fullmatch(base):
                    return None
                base = git(root, "merge-base", base, head).decode().strip()
        elif os.getenv("CI_COMMIT_BEFORE_SHA") or os.getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA"):
            base = os.getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA") or os.environ["CI_COMMIT_BEFORE_SHA"]
            if not OID.fullmatch(base) or not int(base, 16):
                return None
        else:
            branch = os.getenv("GITHUB_BASE_REF") or os.getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME")
            if branch:
                base = revision(root, "origin/" + branch)
            elif os.getenv("GIT_PREVIOUS_SUCCESSFUL_COMMIT"):
                base = revision(root, os.environ["GIT_PREVIOUS_SUCCESSFUL_COMMIT"])
            elif os.getenv("CI") or os.getenv("GITHUB_ACTIONS"):
                return None
            else:
                base = revision(root, "@{u}")
            base = git(root, "merge-base", base, head).decode().strip()
        return base, head, paths(root, base, head)
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        return None


def push_ranges(root, lines):
    for line in lines:
        _, local, _, remote = line.split()
        if not OID.fullmatch(local) or not OID.fullmatch(remote):
            raise ValueError("Invalid Git ref update")
        if not int(local, 16):
            continue  # deleting a ref publishes no files
        head = revision(root, local)
        try:
            base = revision(root, remote) if int(remote, 16) else None
        except subprocess.CalledProcessError:
            base = None
        if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true" and not base:
            raise ValueError("Full history is required to validate a new ref in a shallow clone")
        yield base, head


def versions(root, base, head):
    """Yield unique incoming blob versions and flag those in the outgoing tree."""
    changes = git(root, "log", "--format=", "--raw", "-z", "--no-abbrev", "-m",
                  "--root", "--no-renames", "--diff-filter=AMT", head, *([f"^{base}"] if base else []), "--")
    records = iter(changes.split(b"\0"))
    incoming = {}
    for header in records:
        if not header.strip():
            continue
        name = next(records).decode("utf8", "surrogateescape")
        _, mode, _, oid, _ = header.split()
        if mode.startswith(b"100"):
            incoming[name, oid] = False
    selected = set(paths(root, base, head)) if base else None
    for record in git(root, "ls-tree", "-rz", head).split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        name = name.decode("utf8", "surrogateescape")
        mode, _, oid = header.split()
        if mode.startswith(b"100") and (selected is None or name in selected):
            incoming[name, oid] = True
    return incoming


def blobs(root, entries, limit):
    """Read bounded batches without materializing arbitrary paths on disk."""
    if not entries:
        return
    sizes = git(root, "cat-file", "--batch-check=%(objectsize)",
                data=b"".join(oid + b"\n" for _, oid in entries)).splitlines()
    if len(sizes) != len(entries):
        raise ValueError("Incomplete Git object list")
    pending = []
    for entry, size in zip(entries, sizes):
        if int(size) > limit:
            yield entry, None
        else:
            pending.append(entry)
    for start in range(0, len(pending), 32):
        batch = pending[start:start + 32]
        raw = git(root, "cat-file", "--batch", data=b"".join(oid + b"\n" for _, oid in batch))
        pos = 0
        for entry in batch:
            end = raw.index(b"\n", pos)
            oid, kind, size = raw[pos:end].split()
            if kind != b"blob" or oid != entry[1]:
                raise ValueError("Unexpected Git object")
            pos = end + 1
            yield entry, raw[pos:pos + int(size)].decode("utf8", "replace")
            pos += int(size) + 1
