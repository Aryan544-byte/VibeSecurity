"""Score existing offline checks on OWASP's labeled Python fixtures. Never import test cases."""
import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import cli

REVISION = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
PREFIX = f"BenchmarkPython-{REVISION}/"


def score(label, findings, cwe):
    matching = any(
        f["severity"] in {"critical", "high"} and
        re.fullmatch(r"CWE-0*" + str(int(cwe)), f.get("cwe") or "", flags=re.I)
        for f in findings
    )
    return ("true" if matching == label else "false") + ("_positive" if matching else "_negative")


def metrics(counts):
    tp, fp, tn, fn = (counts[key] for key in
                      ("true_positive", "false_positive", "true_negative", "false_negative"))

    def fraction(n, d):
        return round(n / d, 4) if d else None

    return dict(cases=tp+fp+tn+fn, tp=tp, fp=fp, tn=tn, fn=fn,
                precision=fraction(tp, tp+fp), recall=fraction(tp, tp+fn),
                false_positive_rate=fraction(fp, fp+tn))


def evaluate(archive):
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != "97761539307e95911be4b56d4227bc20b7b9ed479456a7a7a83a334c8f597ec4":
        raise ValueError("Archive differs from the pinned OWASP reference")
    groups = defaultdict(Counter)
    total = Counter()
    seen = set()
    with zipfile.ZipFile(archive) as data:
        labels = data.read(PREFIX + "expectedresults-0.1.csv").decode("utf-8-sig")
        for row in csv.reader(io.StringIO(labels)):
            if not row or row[0].startswith("#"):
                continue
            name, category, expected, cwe = (s.strip() for s in row[:4])
            if name in seen or expected not in {"true", "false"} or not cwe.isdigit():
                raise ValueError("Invalid or duplicate OWASP label")
            seen.add(name)
            path = name + ".py"
            source = data.read(PREFIX + "testcode/" + path).decode("utf8")
            result = score(expected == "true", cli._scan_content(Path(path), source), cwe)
            groups[category][result] += 1
            total[result] += 1
    if not seen:
        raise ValueError("No labels")
    return {
        "dataset": "OWASP BenchmarkPython 0.1",
        "revision": REVISION,
        "archive_sha256": digest,
        "engine": "offline CLI, no Opengrep or dependency queries",
        "metric": "High or critical finding matching expected CWE in the labeled file",
        "overall": metrics(total),
        "categories": {k: metrics(v) for k, v in sorted(groups.items())},
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(ROOT / "tools" / "owasp-python-f129148.zip"), indent=2))
