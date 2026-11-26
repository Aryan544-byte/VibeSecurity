"""Checks the training plumbing on made-up data. No real model is trained."""
import hashlib
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent / "ai" / "training"))

import prepare_data  # noqa: E402

DUMP = """PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);
CREATE TABLE file_change (file_change_id TEXT, hash TEXT, code_before TEXT, programming_language TEXT);
CREATE TABLE method_change (method_change_id TEXT, file_change_id TEXT, code TEXT, before_change TEXT, name TEXT);
CREATE TABLE cve (cve_id TEXT);
INSERT INTO cve VALUES('CVE-1');
INSERT INTO fixes VALUES('CVE-1','h1','https://example.test/repo');
INSERT INTO file_change VALUES('f1','h1','x = 1;
y = ''two'';
','Python');
INSERT INTO file_change VALUES('f2','h1',NULL,'C');
INSERT INTO "method_change" VALUES('m1','f1','def get(uid):
    return db.execute(''select * from u where id='' + uid);
','True','get');
INSERT INTO "method_change" VALUES('m2','f1','def get(uid):
    return db.execute(''select * from u where id=?'', (uid,))
','False','get');
INSERT INTO method_change VALUES('m3','f2','int main(void) { return 0; } /* padding padding */','True','main');
COMMIT;
"""


def test_dump_with_multiline_strings_is_read(tmp_path):
    db = tmp_path / "small.db"
    counts = prepare_data.extract(DUMP.splitlines(keepends=True), db)
    # the C function belongs to a file in another language and is not stored
    assert counts == {"method_change": 2, "file_change": 1, "fixes": 1}
    code = sqlite3.connect(db).execute("SELECT code FROM method_change WHERE method_change_id='m1'").fetchone()[0]
    assert "'select * from u where id=' + uid);\n" in code


def test_samples_are_labelled_and_non_target_languages_dropped(tmp_path):
    db = tmp_path / "small.db"
    prepare_data.extract(DUMP.splitlines(keepends=True), db)
    stats = prepare_data.build_samples(db, tmp_path)
    assert sum(s["vulnerable"] for s in stats.values()) == 1
    assert sum(s["clean"] for s in stats.values()) == 1


def test_a_null_character_in_code_does_not_stop_extraction(tmp_path):
    dump = DUMP.replace("select * from u where id=?", "select *" + chr(0) + " from u where id=?")
    assert prepare_data.extract(dump.splitlines(keepends=True), tmp_path / "n.db")["method_change"] == 2


def test_oversized_functions_are_not_stored(tmp_path):
    huge = "x" * (prepare_data.MAX_CHARS + 1)
    dump = DUMP.replace("select * from u where id=?", huge)
    assert prepare_data.extract(dump.splitlines(keepends=True), tmp_path / "h.db")["method_change"] == 1


def test_unpacking_stops_before_the_drive_is_full(tmp_path, monkeypatch):
    monkeypatch.setattr(prepare_data, "MIN_FREE", 10 ** 18)
    row = "INSERT INTO fixes VALUES('c','h','r');" + chr(10)
    schema = "CREATE TABLE fixes (cve_id TEXT, hash TEXT, repo_url TEXT);" + chr(10)
    with pytest.raises(SystemExit, match="free"):
        prepare_data.extract([schema] + [row] * 10_000, tmp_path / "f.db")
    assert not (tmp_path / "f.tmp").exists()


def test_one_project_cannot_dominate_the_score():
    rows = [{"repo": "big", "code": f"x{i}"} for i in range(50)] + [{"repo": "small", "code": "y"}]
    kept = prepare_data.cap_per_project(rows, 10)
    assert sum(r["repo"] == "big" for r in kept) == 10 and sum(r["repo"] == "small" for r in kept) == 1
    assert kept == prepare_data.cap_per_project(list(reversed(rows)), 10)


PAYLOAD = bytes(range(256)) * 2000


def flaky_server(monkeypatch, script):
    """A local server that follows a script of failures, then answers byte ranges."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    asked = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            header = self.headers.get("Range")
            start = int(header[6:-1]) if header else 0
            asked.append(start)
            step = script.pop(0) if script else "ok"
            if isinstance(step, int):
                self.send_response(step)
                self.end_headers()
                return
            body = PAYLOAD[start:]
            self.send_response(206 if header else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body[:100_000] if step == "cut" else body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setattr(prepare_data, "log", lambda message: None)
    monkeypatch.setattr(prepare_data.time, "sleep", lambda seconds: None)
    return httpd, f"http://127.0.0.1:{httpd.server_port}/f", asked


def test_download_waits_out_server_errors_and_resumes(tmp_path, monkeypatch):
    httpd, url, asked = flaky_server(monkeypatch, [503, "cut", 503, 429])
    prepare_data.download(tmp_path / "a.zip", url, hashlib.md5(PAYLOAD).hexdigest())
    httpd.shutdown()
    assert (tmp_path / "a.zip").read_bytes() == PAYLOAD
    assert asked[0] == 0 and asked[-1] == 100_000  # continued, did not restart


def test_download_gives_up_on_a_refused_request_and_after_too_many_errors(tmp_path, monkeypatch):
    import urllib.error

    httpd, url, asked = flaky_server(monkeypatch, [404])
    with pytest.raises(urllib.error.HTTPError):
        prepare_data.download(tmp_path / "a.zip", url, "x")
    assert len(asked) == 1
    httpd.shutdown()
    monkeypatch.setattr(prepare_data, "RETRIES", 3)
    httpd, url, asked = flaky_server(monkeypatch, [503] * 10)
    with pytest.raises(SystemExit, match="unavailable"):
        prepare_data.download(tmp_path / "b.zip", url, "x")
    assert len(asked) == 4 and not (tmp_path / "b.zip").exists()
    httpd.shutdown()


def test_progress_line_shows_speed_and_time_left():
    line = prepare_data.progress_line(3_200_000_000, 12_710_000_000, 178_000_000, 10)
    assert line == "3.20 of 12.71 GB (25%) | 17.80 MB/s | about 9 min left"
    slow = prepare_data.progress_line(1_000_000_000, 12_710_000_000, 3_000_000, 10)
    assert "300 KB/s" in slow and "hours left" in slow
    assert "waiting for data" in prepare_data.progress_line(5, 10, 0, 10)
    assert prepare_data.progress_line(5_000_000, None, 5_000_000, 5) == "0.01 GB | 1.00 MB/s"


def test_progress_is_reported_during_a_download(tmp_path, monkeypatch):
    httpd, url, _ = flaky_server(monkeypatch, [])
    lines = []
    monkeypatch.setattr(prepare_data, "log", lines.append)
    monkeypatch.setattr(prepare_data, "REPORT_EVERY", 0)
    prepare_data.download(tmp_path / "a.zip", url, hashlib.md5(PAYLOAD).hexdigest())
    httpd.shutdown()
    assert any("B/s" in line and "%" in line for line in lines)


def test_a_project_stays_in_one_split():
    assert len({prepare_data.split_for("https://example.test/repo") for _ in range(5)}) == 1


def test_stopped_training_resumes_to_the_same_result(tmp_path, monkeypatch):
    torch = pytest.importorskip("torch", reason="run with ai/training/venv")
    import common
    import train

    monkeypatch.setattr(common, "RUNS", tmp_path)

    class Tokenizer:
        def __call__(self, texts, **kwargs):
            ids = torch.tensor([[len(t) % 50, t.count("+")] for t in texts])
            return {"input_ids": ids}

        def save_pretrained(self, path):
            pass

    class Tiny(torch.nn.Module):
        def __init__(self):
            super().__init__()
            self.embed = torch.nn.EmbeddingBag(50, 8)
            self.head = torch.nn.Linear(8, 2)

        def forward(self, input_ids):
            return type("Out", (), {"logits": self.head(self.embed(input_ids))})()

        def save_pretrained(self, path):
            Path(path).mkdir(parents=True)
            torch.save(self.state_dict(), Path(path) / "m.pt")

    rows = [{"code": "a" * i + "+" * (i % 3), "label": i % 2} for i in range(1, 33)]
    args = train.build_parser().parse_args(
        ["--batch", "4", "--accumulate", "2", "--epochs", "2", "--save-every", "1", "--lr", "0.05"])
    device = torch.device("cpu")

    def run(folder, interrupt_after=None):
        torch.manual_seed(0)
        model = Tiny()
        real_save = train.save_checkpoint
        calls = []

        def save(*a, **kw):
            real_save(*a, **kw)
            calls.append(1)
            if interrupt_after and len(calls) == interrupt_after:
                raise KeyboardInterrupt

        monkeypatch.setattr(train, "save_checkpoint", save)
        try:
            train.train(model, Tokenizer(), rows, rows[:8], args, folder, device)
        finally:
            monkeypatch.setattr(train, "save_checkpoint", real_save)
        return model

    straight = run(tmp_path / "a")
    with pytest.raises(KeyboardInterrupt):
        run(tmp_path / "b", interrupt_after=3)  # stop part way through
    resumed = run(tmp_path / "b")
    for x, y in zip(straight.state_dict().values(), resumed.state_dict().values()):
        assert torch.allclose(x, y)
    assert (tmp_path / "b" / "best" / "m.pt").exists()
    assert len(list((tmp_path / "b").glob("step-*"))) <= 2
