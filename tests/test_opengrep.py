import pytest

from scanner.opengrep import analyze_files, engine_path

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
