import json
import subprocess
import sys
from pathlib import Path

import pytest
import cli
import git_scope


def commit(root, path, content):
    (root / path).write_text(content, encoding="utf8")
    git_scope.git(root, "add", "--", path)
    git_scope.git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                  "-c", "commit.gpgsign=false", "-c", "core.hooksPath=empty-hooks",
                  "commit", "-qm", "fixture")
    return git_scope.revision(root, "HEAD")


@pytest.fixture
def repo(tmp_path):
    git_scope.git(tmp_path, "init", "-q")
    base = commit(tmp_path, "README.md", "demo")
    middle = commit(tmp_path, "profile view.ts", "export const first = 1;")
    head = commit(tmp_path, "notes.md", "docs")
    return tmp_path, base, middle, head


def test_ci_event_range_and_fallback(repo, monkeypatch):
    root, base, _, head = repo
    event = root / ".git" / "event.json"
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    event.write_text(json.dumps({"before": base, "after": head}))
    assert git_scope.select(root) == (base, head, ["notes.md", "profile view.ts"])
    event.write_text(json.dumps({"before": head, "after": head}))
    assert git_scope.select(root)[2] == []
    event.write_text(json.dumps({"before": "0" * 40, "after": head}))
    assert git_scope.select(root) is None
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    event.write_text(json.dumps({"pull_request": {"base": {"sha": base}}}))
    assert len(git_scope.select(root)[2]) == 2


def test_offline_push_checks_history_and_committed_content(repo):
    root, base, _, head = repo
    bad = commit(root, "app.js", 'const stripe = "sk_' + 'live_' + 'Q1w2E3r4' * 4 + '";')
    good = commit(root, "app.js", "const ok = true;")

    def push(old, new):
        return subprocess.run([sys.executable, cli.__file__, ".", "--pre-push", "--offline"], cwd=root,
                              input=f"refs/heads/main {new} refs/heads/main {old}\n",
                              capture_output=True, text=True, timeout=20)

    assert push(base, head).returncode == 0
    for tip in [bad, good]:
        result = push(head, tip)
        assert result.returncode == 1 and "Push blocked" in result.stderr
        assert "Q1w2" not in result.stdout
    assert push(bad, good).returncode == 0
    assert push("0" * 40, good).returncode == 1
    assert push(good, "0" * 40).returncode == 0


def test_offline_never_delivers_alerts(repo, monkeypatch, capsys):
    root, *_ = repo
    monkeypatch.setattr(cli, "notify_realtime_stream", lambda *args: pytest.fail("sent telemetry"))
    monkeypatch.setattr(sys, "argv", ["cli.py", str(root), "--offline", "--json"])
    try:
        cli.main()
    except SystemExit as exit_result:
        assert exit_result.code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["offline"] and result["dependency_check"] == result["opengrep_status"] == "skipped"


def test_required_engine_outage_blocks(repo, monkeypatch, capsys):
    root, *_ = repo
    monkeypatch.setattr(cli, "opengrep_analyze_files", lambda _: {"status": "unavailable"})
    monkeypatch.setattr(sys, "argv", ["cli.py", str(root), "--require-opengrep", "--no-deps", "--json"])
    with pytest.raises(SystemExit) as failure:
        cli.main()
    assert failure.value.code == 2
    assert json.loads(capsys.readouterr().out)["decision"] == "blocked"


def test_multi_commit_build_blocks_earlier_fixture(repo, monkeypatch):
    root, base, *_ = repo
    commit(root, "more.js", 'const stripe = "sk_' + 'live_' + 'Q1w2E3r4' * 4 + '";')
    head = commit(root, "notes.md", "docs only")
    event = root / ".git" / "event.json"
    event.write_text(json.dumps({"before": base, "after": head}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    run = subprocess.run([sys.executable, cli.__file__, ".", "--changed-only", "--offline", "--json"],
                         cwd=root, capture_output=True, text=True, timeout=20)
    assert run.returncode == 1
    report = json.loads(run.stdout)
    assert report["decision"] == "blocked"
    assert report["base_revision"] == base and report["revision"] == head
    assert report["total_files_scanned"] == 3
    assert any(f["file"] == "more.js" for f in report["findings"])


def test_published_benchmark_totals():
    data = Path(__file__).resolve().parents[1] / "benchmarks" / "owasp_python_results.json"
    report = json.loads(data.read_text(encoding="utf8"))
    assert report["overall"]["cases"] == 1230
    for key in ("tp", "fp", "tn", "fn", "cases"):
        assert sum(c[key] for c in report["categories"].values()) == report["overall"][key]
