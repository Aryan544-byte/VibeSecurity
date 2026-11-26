"""
Both sides of running the model on a separate computer:
- code_model.py's client side (the website calling out)
- model_service.py's server side (the PC answering)
"""
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

sys.path.append(str(Path(__file__).resolve().parent.parent / "ai" / "training"))

import scanner.code_model as cm  # noqa: E402

TOKEN = "a-long-enough-shared-secret-123"
_RealClient = httpx.Client  # captured before any test patches cm.httpx.Client (the same module object)


def fake_client(monkeypatch, handler):
    monkeypatch.setattr(cm.httpx, "Client",
                        lambda **kw: _RealClient(transport=httpx.MockTransport(handler)))


# ---------------------------------------------------------------- client side

def test_a_remote_service_is_used_instead_of_loading_the_local_model(monkeypatch):
    monkeypatch.setenv("MODEL_SERVICE_URL", "http://model.local")
    monkeypatch.setenv("MODEL_SERVICE_TOKEN", TOKEN)

    def handler(request):
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        assert request.url.path == "/score"
        return httpx.Response(200, json={
            "status": "ok",
            "findings": [{"id": "model_hint:a.py:1", "name": "x", "severity": "info"}],
            "flagged": [{"file": "a.py", "first": 1}],
        })

    fake_client(monkeypatch, handler)

    def never(*a, **kw):
        raise AssertionError("the local model must not load when a remote service is configured")

    monkeypatch.setattr(cm, "_load", never)
    result = cm.review({"a.py": "code"})
    assert result["status"] == "ok"
    assert result["flagged"] == [{"file": "a.py", "first": 1}]
    assert result["findings"][0]["id"] == "model_hint:a.py:1"


def test_an_unreachable_computer_is_unavailable_not_an_error(monkeypatch):
    monkeypatch.setenv("MODEL_SERVICE_URL", "http://model.local")
    monkeypatch.setenv("MODEL_SERVICE_TOKEN", TOKEN)

    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    fake_client(monkeypatch, handler)
    assert cm.review({"a.py": "code"})["status"] == "unavailable"


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_a_rejected_or_failing_call_is_reported_as_failed(monkeypatch, status):
    monkeypatch.setenv("MODEL_SERVICE_URL", "http://model.local")
    monkeypatch.setenv("MODEL_SERVICE_TOKEN", TOKEN)
    fake_client(monkeypatch, lambda request: httpx.Response(status))
    assert cm.review({"a.py": "code"})["status"] == "failed"


def test_without_a_token_nothing_is_sent_anywhere(monkeypatch):
    monkeypatch.setenv("MODEL_SERVICE_URL", "http://model.local")
    monkeypatch.delenv("MODEL_SERVICE_TOKEN", raising=False)

    def never(*a, **kw):
        raise AssertionError("no request should be made without a token")

    monkeypatch.setattr(cm.httpx, "Client", never)
    assert cm.review({"a.py": "code"})["status"] == "unavailable"


def test_at_most_20_files_and_50000_chars_each_are_sent(monkeypatch):
    monkeypatch.setenv("MODEL_SERVICE_URL", "http://model.local")
    monkeypatch.setenv("MODEL_SERVICE_TOKEN", TOKEN)
    sent = {}

    def handler(request):
        sent.update(__import__("json").loads(request.content)["files"])
        return httpx.Response(200, json={"status": "ok", "findings": [], "flagged": []})

    fake_client(monkeypatch, handler)
    files = {f"f{i}.py": "x" * 70_000 for i in range(30)}
    cm.review(files)
    assert len(sent) == cm.REMOTE_MAX_FILES
    assert all(len(text) <= cm.REMOTE_MAX_FILE_CHARS for text in sent.values())


# ---------------------------------------------------------------- server side

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MODEL_SERVICE_TOKEN", TOKEN)
    monkeypatch.setattr(cm, "_load", lambda: (None, None, None, 0.6, 384))
    monkeypatch.setattr(cm, "score", lambda texts: [0.9 for _ in texts])
    import importlib

    import model_service
    importlib.reload(model_service)
    model_service._history.clear()
    return TestClient(model_service.app)


def auth(token=TOKEN):
    return {"Authorization": f"Bearer {token}"}


def test_wrong_or_missing_token_is_refused(client):
    body = {"files": {"a.py": "def f(x):\n    return x + 1\n"}}
    assert client.post("/score", json=body).status_code == 403
    assert client.post("/score", json=body, headers=auth("wrong")).status_code == 403


def test_a_correct_call_scores_the_code_and_hides_the_score_and_text(client):
    body = {"files": {"a.py": "def f(x):\n    v = x + 'y' * 40 + 'z' * 40\n    return run(v, x, v)\n"}}
    res = client.post("/score", json=body, headers=auth())
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok" and data["flagged"] == [{"file": "a.py", "first": 1}]
    assert "code" not in str(data) and "score" not in data["flagged"][0]


def test_no_token_configured_on_this_computer_refuses_cleanly(client, monkeypatch):
    monkeypatch.delenv("MODEL_SERVICE_TOKEN", raising=False)
    res = client.post("/score", json={"files": {"a.py": "x"}}, headers=auth())
    assert res.status_code == 503


def test_too_many_requests_are_rate_limited(client, monkeypatch):
    import model_service

    monkeypatch.setattr(model_service, "RATE_LIMIT", 2)
    body = {"files": {"a.py": "def f(x):\n    return x\n"}}
    for _ in range(2):
        assert client.post("/score", json=body, headers=auth()).status_code == 200
    assert client.post("/score", json=body, headers=auth()).status_code == 429


def test_health_does_not_need_a_token(client):
    assert client.get("/health").status_code == 200
