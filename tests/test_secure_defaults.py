import hashlib
import hmac
import json

import pytest

from scanner.python_ast_checker import analyze_python_ast
from api import payments


@pytest.mark.parametrize("source, expected", [
    ("import hashlib as h\nvalue = h.new('sha1')", "CWE-328"),
    ("from hashlib import md5 as digest\nvalue = digest()", "CWE-328"),
    ("import random as r\nsession_token = r.getrandbits(128)", "CWE-330"),
    ("response.set_cookie('session', value, secure=False)", "CWE-614"),
])
def test_default_lint(source, expected):
    result = analyze_python_ast(source)
    assert result["parsed"] and expected in result["confirmed_cwes"]
    assert all(f["fix"] and f["business"] for f in result["findings"])


@pytest.mark.parametrize("source", [
    "import hashlib\nvalue = hashlib.md5(data, usedforsecurity=False)",
    "import hashlib\ncache_key = hashlib.md5(data)",
    "import hashlib\nvalue = hashlib.sha256(data)",
    "import random\nscore = random.random()",
    "import random\nsession_token = random.SystemRandom().getrandbits(128)",
    "import secrets\nsession_token = secrets.token_urlsafe(24)",
    "import random\ndef example(random):\n    token = random.random()",
    "response.set_cookie('session', value, secure=True)",
    "response.set_cookie('session', value, **config)",
])
def test_lint_preserves_benign_uses(source):
    assert not analyze_python_ast(source)["findings"]


def test_payment_webhook_rejects_malformed_and_wrong_variants(monkeypatch):
    from fastapi.testclient import TestClient
    from main import app

    monkeypatch.setattr(payments, "LEMON_SQUEEZY_WEBHOOK_SECRET", "fixture")
    monkeypatch.setattr(payments, "PLAN_VARIANTS", {"pro_monthly": "101"})
    monkeypatch.setattr(payments, "get_supabase", lambda: pytest.fail("unexpected database write"))
    client = TestClient(app)
    metadata = {"event_name": "subscription_created",
                "custom_data": {"user_id": "user", "plan": "pro", "period": "monthly"}}
    attributes = {"user_email": "fixture@example.invalid", "customer_id": 1, "variant_id": 202, "status": "active"}
    for payload in [None, {"meta": []}, {"meta": metadata},
                    {"meta": metadata, "data": {"id": "id", "attributes": attributes}}]:
        body = json.dumps(payload).encode()
        signature = hmac.new(b"fixture", body, hashlib.sha256).hexdigest()
        res = client.post("/api/v1/payments/webhook", content=body, headers={"x-signature": signature})
        assert res.status_code == 400
