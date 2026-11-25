import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

import api.ai_routes
import api.payments
import api.routes
from ai import VulnAIEngine
from api import limiter
from api.auth import require_user
from main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(api.ai_routes, "_ai_engine", VulnAIEngine(data_dir=str(tmp_path)))
    limiter._request_history.clear()
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.mark.parametrize("path,body", [
    ("/api/v1/alerts/send-email", {}),
    ("/api/v1/reports/pdf", {"scan_id": "abc"}),
    ("/api/v1/payments/checkout", {"plan": "pro", "period": "monthly"}),
])
def test_sign_in_required(client, path, body):
    assert client.post(path, json=body).status_code == 401


def test_training_needs_the_admin_token(client, monkeypatch):
    assert client.post("/api/v1/ai/retrain").status_code == 403
    assert client.post("/api/v1/ai/learn", json={"findings": []}).status_code == 403
    monkeypatch.setenv("AI_ADMIN_TOKEN", "test-admin-token")
    ok = client.post("/api/v1/ai/retrain", headers={"X-Admin-Token": "test-admin-token"})
    assert ok.status_code == 200


def test_db_proxy_only_serves_known_tables(client):
    auth = {"Authorization": "Bearer x"}
    assert client.get("/api/v1/db/secrets", headers=auth).status_code == 403
    assert client.patch("/api/v1/db/profiles", headers=auth, json={}).status_code == 403


@pytest.mark.parametrize("path", ["/api/v1/scan/url", "/api/v1/scan/full"])
def test_internal_scan_targets_are_rejected(client, path):
    assert client.post(path, json={"url": "http://169.254.169.254/"}).status_code == 400


def test_alert_goes_only_to_the_signed_in_user(client, monkeypatch):
    sent = {}

    async def fake_send(**kwargs):
        sent.update(kwargs)
        return {"success": True, "id": "1", "recipient": kwargs["to_email"]}

    monkeypatch.setattr(api.routes, "send_resend_email", fake_send)
    app.dependency_overrides[require_user] = lambda: {"id": "u1", "email": "me@example.com"}
    res = client.post("/api/v1/alerts/send-email",
                      json={"to_email": "victim@example.com", "html": "<b>phish</b>"})
    assert res.status_code == 200
    assert sent["to_email"] == "me@example.com" and "html" not in sent


def test_pdf_report_is_pro_only_and_escapes_content(client, monkeypatch):
    from api.reports import ReportRequest, build_pdf

    app.dependency_overrides[require_user] = lambda: {"id": "u1", "email": "me@example.com"}
    assert client.post("/api/v1/reports/pdf", json={"scan_id": "abc"}).status_code == 403
    report = ReportRequest(scan_id="abc", findings=[
        {"title": "<script> & <b>", "technical_detail": "a < b\nc", "severity": "high"}])
    assert build_pdf(report).startswith(b"%PDF")


def test_webhook_fails_closed_and_checks_signatures(client, monkeypatch):
    assert client.post("/api/v1/payments/webhook", content=b"{}").status_code == 503
    monkeypatch.setattr(api.payments, "LEMON_SQUEEZY_WEBHOOK_SECRET", "s3cret")
    bad = client.post("/api/v1/payments/webhook", content=b"{}", headers={"x-signature": "nope"})
    assert bad.status_code == 400


def test_expiry_downgrades_without_deleting(client, monkeypatch):
    calls = []

    class Table:
        def __getattr__(self, name):
            def record(*args):
                calls.append((name, args))
                return self
            return record

    monkeypatch.setattr(api.payments, "LEMON_SQUEEZY_WEBHOOK_SECRET", "s3cret")
    monkeypatch.setattr(api.payments, "get_supabase", lambda: Table())
    body = json.dumps({"meta": {"event_name": "subscription_expired",
                                "custom_data": {"user_id": "u1"}}}).encode()
    signature = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    res = client.post("/api/v1/payments/webhook", content=body, headers={"x-signature": signature})
    assert res.status_code == 200
    names = [name for name, _ in calls]
    assert "update" in names and "delete" not in names


def test_github_status_route_is_reachable(client):
    res = client.get("/api/v1/scan/github-status", params={"repo": "someone/else"})
    assert res.json()["installed"] is False


def test_code_scan_finds_issues_without_training(client):
    engine = api.ai_routes.get_ai_engine()
    res = client.post("/api/v1/scan/code", json={"api_route_code": "eval(req.body.code)"})
    assert res.status_code == 200 and res.json()["findings"]
    assert engine.ml_engine.get_model_stats()["training_samples"] == 0
