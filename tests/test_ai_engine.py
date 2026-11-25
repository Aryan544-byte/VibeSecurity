import asyncio
from pathlib import Path

import pytest

from ai import VulnAIEngine
from ai.redact import redact_text

CLEAN = "def add(a: int, b: int) -> int:\n    return a + b\n"
SQLI = "cursor.execute(\"SELECT * FROM users WHERE id = '\" + request.args.get('id') + \"'\")"


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def engine(tmp_path):
    return VulnAIEngine(data_dir=str(tmp_path))


def total(engine, code):
    return run(engine.full_analysis(code=code, scan_type="code"))["total_findings"]


def test_detects_sql_injection_and_passes_clean_code(engine):
    assert total(engine, SQLI) > 0
    assert total(engine, CLEAN) == 0


def test_clean_code_stays_clean_after_learning_vulnerabilities(engine):
    for _ in range(60):
        findings = run(engine.full_analysis(code=SQLI, scan_type="code"))["findings"]
        run(engine.learn_from_scan_result({"code": SQLI, "findings": findings}))
    run(engine.retrain_models())
    assert total(engine, CLEAN) == 0


def test_baseline_waits_for_enough_clean_samples(engine):
    detector = engine.ml_engine.anomaly_detector
    for _ in range(detector.MIN_TRAINING_SAMPLES - 1):
        run(engine.learn_from_scan_result({"code": CLEAN, "findings": []}))
    assert not detector._trained
    run(engine.learn_from_scan_result({"code": CLEAN, "findings": []}))
    assert detector._trained


def test_unreviewed_ml_guesses_are_not_learned(engine):
    guess = {"id": "ml_x", "source": "ml_engine", "category": "ML Anomaly Detection", "title": "guess"}
    assert run(engine.learn_from_scan_result({"code": CLEAN, "findings": [guess]}))["status"] == "ignored"


def test_secrets_never_reach_disk(engine, tmp_path):
    key = "sk_" + "live_" + "Z9y8X7w6" * 4
    password = "hunter2-very-private"
    run(engine.learn_from_scan_result({
        "code": f'const k = "{key}"; const db_password = "{password}";',
        "headers": {"Authorization": f"Bearer {password}"},
        "findings": [{"id": "s", "title": "Key", "category": "secrets", "severity": "critical",
                      "evidence": f'key="{key}"', "description": f"password: '{password}'"}],
    }))
    engine.ml_engine._save_models()
    for path in Path(tmp_path).rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert key.encode() not in data and password.encode() not in data, path.name


def test_redaction_keeps_ordinary_code():
    code = "const token = getToken(); if (password === input) {}"
    assert redact_text(code) == code
