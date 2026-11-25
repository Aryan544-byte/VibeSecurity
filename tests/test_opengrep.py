import pytest

from scanner.opengrep import analyze_files, engine_path, is_supported_code, superseded

needs_engine = pytest.mark.skipif(not engine_path(), reason="Opengrep is not installed")


def rules_found(code, name):
    result = analyze_files({name: code})
    assert result["status"] == "ok"
    return {f["id"].split(":", 1)[0] for f in result["findings"]}


def test_missing_engine_is_reported_not_hidden(monkeypatch):
    monkeypatch.setenv("OPENGREP_PATH", "/does/not/exist")
    assert analyze_files({"a.js": "eval(req.body.x)"})["status"] == "unavailable"


@needs_engine
def test_follows_request_data_through_variables():
    code = ("app.get('/f', (req, res) => {\n  const name = req.query.name;\n"
            "  const full = './files/' + name;\n  res.send(fs.readFileSync(full));\n});\n")
    assert "js-path-traversal" in rules_found(code, "a.js")


@needs_engine
def test_safe_forms_are_not_reported():
    safe = ("app.get('/u', (req, res) => {\n  db.query('SELECT * FROM u WHERE id = $1', [req.query.id]);\n"
            "  fs.readFileSync(path.join(DIR, path.basename(req.query.f)));\n"
            "  document.body.textContent = req.query.q;\n});\n")
    assert rules_found(safe, "a.js") == set()
    assert rules_found("def f(c, n):\n    c.execute('select * from u where n = %s', (n,))\n", "a.py") == set()


@needs_engine
def test_typescript_and_python():
    assert "js-sql-injection" in rules_found(
        "function h(req: Request, db: any) { const q = req.body.q; db.query(q); }", "a.ts")
    assert "py-unsafe-deserialization" in rules_found(
        "def load(request):\n    raw = request.data\n    return pickle.loads(raw)\n", "a.py")


@needs_engine
def test_a_hostile_file_name_stays_inside_the_temporary_folder():
    result = analyze_files({"../../escape.js": "eval(req.body.x)"})
    assert result["status"] == "ok" and result["findings"][0]["file"] == "../../escape.js"


def test_only_injection_type_findings_are_superseded():
    assert superseded({"id": "sql_string_concat:a.js"}) and superseded({"id": "x", "cwe_id": "CWE-78"})
    assert superseded({"id": "zd-1", "category": "path_traversal"})
    for kept in ({"id": "api_no_auth"}, {"id": "dangerous_set_inner_html"}, {"id": "nosql_injection_risk"},
                 {"id": "secret", "category": "Secrets"}, {"id": "x", "cwe_id": "CWE-295"}):
        assert not superseded(kept)


def test_other_languages_keep_the_older_findings():
    assert is_supported_code("const a = 1;") and is_supported_code("def f(x):\n    return x")
    assert not is_supported_code("<?php $q = 'select ' . $_GET['id'];")
    assert not is_supported_code("public class A { public void run() {} }")
    assert not is_supported_code("SELECT * FROM users;")


def scan_code(code):
    from fastapi.testclient import TestClient

    from api import limiter
    from main import app

    limiter._request_history.clear()
    res = TestClient(app).post("/api/v1/scan/code", json={"api_route_code": code})
    assert res.status_code == 200
    return {f["id"].split(":", 1)[0] for f in res.json()["findings"]}


SAFE_COMMAND = ("const { execFile } = require('child_process');\n"
                "function ping(host) {\n  execFile('ping', ['-c', '1', host], done);\n}")


@needs_engine
def test_code_scan_drops_a_false_alarm_the_analyser_disagrees_with(monkeypatch, tmp_path):
    import api.ai_routes
    from ai import VulnAIEngine

    monkeypatch.setattr(api.ai_routes, "_ai_engine", VulnAIEngine(data_dir=str(tmp_path)))
    assert "shell_injection_exec" not in scan_code(SAFE_COMMAND)
    # without the analyser nothing is removed
    monkeypatch.setenv("OPENGREP_PATH", "/does/not/exist")
    assert "shell_injection_exec" in scan_code(SAFE_COMMAND)

