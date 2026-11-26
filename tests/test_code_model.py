"""The experimental model's wiring. The model itself is replaced by a stand-in."""
import pytest
from fastapi.testclient import TestClient

import scanner.code_model as cm
from api import limiter
from main import app
from scanner.ai_discovery import select_excerpts

PY = "import os\n\ndef run(name):\n    path = os.path.join('/data', name)\n    return open(path).read()\n\ndef tiny():\n    pass\n"
JS = """const express = require('express');
app.get('/file/:name', async (req, res) => {
  const text = "a } brace in a string"; // and one in a comment }
  const data = await read(req.params.name);
  res.send(data + text);
});

export async function remove(id) {
  await db.items.delete({ where: { id: id } });
  return { removed: id, at: Date.now() };
}
"""


def test_python_and_javascript_functions_are_found_whole():
    [py] = cm.functions_in("a.py", PY)
    assert py["first"] == 3 and py["code"].startswith("def run")
    route, remove = cm.functions_in("a.ts", JS)
    assert route["first"] == 2 and route["code"].endswith("}") and "res.send" in route["code"]
    assert remove["code"].startswith("export async function remove") and "removed" in remove["code"]
    assert cm.functions_in("a.php", PY) == [] and cm.functions_in("a.py", "def (:") == []


@pytest.fixture
def stand_in(monkeypatch):
    monkeypatch.setattr(cm, "_load", lambda: (None, None, None, 0.6, 384))
    monkeypatch.setattr(cm, "score", lambda texts: [0.9 for _ in texts])


def many(count):
    return {"m.py": "".join(f"def f{i}(x):\n    value = x + {i}\n    return value * value + {i} + len(str(x))\n"
                            for i in range(count))}


def test_hints_are_few_mild_and_marked(stand_in):
    result = cm.review(many(20))
    assert result["status"] == "ok" and len(result["findings"]) == cm.MAX_HINTS and len(result["flagged"]) == 20
    for hint in result["findings"]:
        assert hint["severity"] == "info" and hint["name"].startswith("[Experimental model]")


def test_below_the_line_nothing_is_said(monkeypatch, stand_in):
    monkeypatch.setattr(cm, "score", lambda texts: [0.59 for _ in texts])
    assert cm.review(many(3))["findings"] == []


def test_missing_model_or_failure_never_breaks_a_scan(monkeypatch, tmp_path, stand_in):
    def broken(texts):
        raise RuntimeError("out of memory")

    monkeypatch.setattr(cm, "score", broken)
    assert cm.review(many(2))["status"] == "failed"
    monkeypatch.undo()
    monkeypatch.setenv("CODE_MODEL_ENABLED", "1")
    monkeypatch.setenv("CODE_MODEL_PATH", str(tmp_path))
    assert cm.review(many(2))["status"] == "unavailable"


def test_hints_do_not_change_the_risk_score(monkeypatch):
    def scan():
        limiter._request_history.clear()
        return TestClient(app).post("/api/v1/scan/code", json={"api_route_code": PY}).json()

    without = scan()
    monkeypatch.setattr(cm, "_load", lambda: (None, None, None, 0.6, 384))
    monkeypatch.setattr(cm, "score", lambda texts: [0.9 for _ in texts])
    with_hints = scan()
    assert with_hints["code_model"] == "ok" and without["code_model"] == "unavailable"
    assert any(f["id"].startswith("model_hint") for f in with_hints["findings"])
    assert with_hints["risk_score"] == without["risk_score"]


def test_ai_review_reads_what_the_model_points_at():
    quiet = "def total(items):\n    result = 0\n    for item in items:\n        result += item\n    return result\n"
    assert select_excerpts({"q.py": quiet})[0] == []
    excerpts, _ = select_excerpts({"q.py": quiet}, flagged=[{"file": "q.py", "first": 1}])
    assert excerpts and 1 in excerpts[0]["lines"]
    files = {"busy.py": "db.query(request.args)\n" * 30, "q.py": quiet}
    first, _ = select_excerpts(files, budget=300, flagged=[{"file": "q.py", "first": 1}])
    assert first[0]["file"] == "q.py"
