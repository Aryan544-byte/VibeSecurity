"""Tests covering PDF-proposal completions: Python AST checker, dual-layer fixes,
local pre-push hook, GitLab/Jenkins CI templates, and external benchmark adapters.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmarks"))

import cli as vibe_cli
import cwe_top25
import external
from scanner.header_auditor import audit_headers, check_script_integrity
from scanner.opengrep import _REMEDIATION_MAP, analyze_files as opengrep_analyze_files, engine_path
from scanner.python_ast_checker import analyze_python_ast, filter_regex_false_positives
from scanner.rate_prober import probe_auth_rate_limit, probe_rate_limits
from scanner.supabase_rls_tester import test_rls_with_anon_key as run_rls_table_probe
from scanner.url_scanner import _format_finding

needs_opengrep = pytest.mark.skipif(not engine_path(), reason="Opengrep is not installed")


# ------------------------------------------------------------------ Python AST


def test_python_ast_detects_real_vulnerabilities_with_dual_layer_fixes():
    vuln_code = "\n".join([
        "import os, pickle, yaml, jwt, requests, subprocess",
        "def handler(request, cursor):",
        "    name = request.args['name']",
        "    cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        "    os.system('ping ' + name)",
        "    subprocess.run('ls ' + name, shell=True)",
        "    eval(request.args['expr'])",
        "    pickle.loads(request.data)",
        "    yaml.load(request.data)",
        "    requests.get('http://169.254.169.254/latest/meta-data/')",
        "    requests.get(request.args['url'], verify=False)",
        "    jwt.decode(request.headers['tok'], options={'verify_signature': False})",
        "    open(request.args['file']).read()",
    ])
    res = analyze_python_ast(vuln_code)
    assert res["parsed"] is True
    ids = {f["id"] for f in res["findings"]}
    assert {
        "py_ast_sql_injection",
        "py_ast_command_injection",
        "py_ast_code_injection",
        "py_ast_unsafe_deserialization",
        "py_ast_ssrf_metadata",
        "py_ast_ssrf",
        "py_ast_tls_disabled",
        "py_ast_jwt_unverified",
        "py_ast_path_traversal",
    } <= ids
    for f in res["findings"]:
        assert f["cwe"].startswith("CWE-")
        assert f["business"]
        assert f["fix"]
        assert f["line"] >= 1


def test_python_ast_ignores_safe_code_comments_and_strings():
    safe_code = '''
"""
Never run:
    eval(request.args['x'])
    pickle.loads(data)
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
"""
import ast, json, os, subprocess, yaml, requests, jwt

# os.system("rm -rf " + user_input)
def safe_handler(request, cursor):
    name = request.args["name"]
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    subprocess.run(["tar", "czf", "out.tgz", "--", name], shell=False, check=True)
    val = ast.literal_eval(request.args["v"])
    data = json.loads(request.data)
    cfg = yaml.safe_load(request.data)
    cfg2 = yaml.load(request.data, Loader=yaml.SafeLoader)
    r = requests.get("https://api.example.com/ok", timeout=5)
    tok = jwt.decode(request.headers["tok"], "KEY", algorithms=["HS256"])
    safe_name = os.path.basename(request.args["file"])
    return val, data, cfg, cfg2, r, tok, open(safe_name).read()
'''
    res = analyze_python_ast(safe_code)
    assert res["parsed"] is True
    assert res["findings"] == []

    noisy_regex = [
        {"id": "eval_with_variable", "severity": "critical"},
        {"id": "sql_string_concat", "severity": "critical"},
        {"id": "insecure_deserialization", "severity": "critical"},
        {"id": "disabled_ssl_verification", "severity": "high"},
        {"id": "api_no_auth", "severity": "critical"},  # unrelated rule must be kept
    ]
    kept = filter_regex_false_positives(noisy_regex, res)
    assert [f["id"] for f in kept] == ["api_no_auth"]


def test_python_ast_handles_syntax_error_gracefully():
    res = analyze_python_ast("def broken(:\n  pass")
    assert res == {"parsed": False, "findings": [], "confirmed_cwes": set()}


# ------------------------------------------------------------------ Opengrep & Remediation


def test_every_security_yml_rule_has_dual_layer_remediation():
    rules_text = (ROOT / "backend" / "rules" / "security.yml").read_text(encoding="utf-8")
    rule_ids = re.findall(r"^\s*-\s+id:\s*([a-z0-9\-]+)\s*$", rules_text, flags=re.MULTILINE)
    assert len(rule_ids) >= 24
    for rid in rule_ids:
        assert rid in _REMEDIATION_MAP, f"Missing remediation entry for {rid}"
        business, fix = _REMEDIATION_MAP[rid]
        assert len(business) > 25 and "not just matching text" not in business.lower()
        assert fix and len(fix.strip()) > 10


@needs_opengrep
def test_opengrep_new_section4_rules_and_fixes():
    js_bad = (
        "const el = <div dangerouslySetInnerHTML={{ __html: userHtml }} />;\n"
        "const u = await User.findOne(req.body);\n"
        "await fetch('http://169.254.169.254/latest/meta-data/');\n"
    )
    res = opengrep_analyze_files({"app.tsx": js_bad})
    assert res["status"] == "ok"
    by_rule = {f["id"].split(":", 1)[0]: f for f in res["findings"]}
    assert {"js-dangerously-set-inner-html", "js-nosql-injection", "js-ssrf-cloud-metadata"} <= set(by_rule)
    for rid in ("js-dangerously-set-inner-html", "js-nosql-injection", "js-ssrf-cloud-metadata"):
        assert by_rule[rid]["fix"]
        assert by_rule[rid]["cwe"].startswith("CWE-")
        assert by_rule[rid]["business"]

    py_res = opengrep_analyze_files({"ssrf.py": "import requests\nrequests.get('http://169.254.169.254/latest/')\n"})
    assert py_res["status"] == "ok"
    assert any(f["id"].startswith("py-ssrf-cloud-metadata:") for f in py_res["findings"])


def test_header_auditor_attaches_fixes():
    findings = audit_headers({"Access-Control-Allow-Origin": "*"}, "http://example.com")
    assert findings
    assert all(f.get("fix") for f in findings)
    sri = check_script_integrity('<script src="https://cdn.example.net/a.js"></script>', "https://app.example.com")
    assert sri and sri[0].get("fix")


def test_rls_tester_and_rate_prober_include_hardened_fixes(monkeypatch):
    class FakeResp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    class FakeRLSClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, params=None):
            return FakeResp(200, [{"id": 1, "email": "a@example.com"}])

    monkeypatch.setattr("scanner.supabase_rls_tester.GuardedAsyncClient", FakeRLSClient)
    rls_findings = asyncio.run(run_rls_table_probe("https://proj.supabase.co", "anon", ["profiles"]))
    assert len(rls_findings) == 1
    assert 'ALTER TABLE "profiles" ENABLE ROW LEVEL SECURITY;' in rls_findings[0]["fix"]
    assert "Anonymous read observed" in rls_findings[0]["name"]
    assert "cannot establish" in rls_findings[0]["business"]
    assert "250 Crore" not in rls_findings[0]["business"]

    formatted = _format_finding(
        id=rls_findings[0]["id"],
        title=rls_findings[0]["name"],
        severity=rls_findings[0]["severity"],
        category=rls_findings[0]["category"],
        technical=rls_findings[0]["technical"],
        business=rls_findings[0]["business"],
        evidence=rls_findings[0]["evidence"],
        fix_available=bool(rls_findings[0].get("fix")),
        fix_code=rls_findings[0].get("fix"),
    )
    assert formatted["fix_available"] is True and "ENABLE ROW LEVEL SECURITY" in formatted["fix_code"]

    class FakeRateClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url):
            return FakeResp(200, {})

        async def post(self, url, json=None, headers=None):
            return FakeResp(401, {})

    monkeypatch.setattr("scanner.rate_prober.GuardedAsyncClient", FakeRateClient)
    rate_findings = asyncio.run(probe_rate_limits(["/api/generate"], "https://app.example.com"))
    assert rate_findings and "@upstash/ratelimit" in rate_findings[0]["fix"]
    auth_findings = asyncio.run(probe_auth_rate_limit("https://app.example.com"))
    assert auth_findings and "@upstash/ratelimit" in auth_findings[0]["fix"]


# ------------------------------------------------------------------ Pre-Push Hook & CI


def test_install_git_hook_is_local_offline_and_changed_only(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    vibe_cli.install_git_hook()
    hook = (tmp_path / ".git" / "hooks" / "pre-push").read_text(encoding="utf-8")
    assert "--pre-push" in hook and "--offline" in hook
    assert b"\r" not in (tmp_path / ".git" / "hooks" / "pre-push").read_bytes()
    assert "--fail-on high" in hook
    assert Path(sys.executable).resolve().as_posix() in hook


def test_gitlab_and_jenkins_ci_templates_exist_and_use_valid_cli_flags():
    gitlab = (ROOT / "ci" / "gitlab-ci.yml").read_text(encoding="utf-8")
    jenkins = (ROOT / "ci" / "Jenkinsfile").read_text(encoding="utf-8")
    for text in (gitlab, jenkins):
        assert "backend/cli.py" in text
        for flag in ("--fail-on", "--scan-mode", "--output", "--sarif", "--no-deps"):
            assert flag in text


# ------------------------------------------------------------------ Benchmarks


def test_cwe_top25_report_covers_web_and_ai_cwes():
    report = cwe_top25.build_report(ROOT)
    assert report["cwe_top_25"]["total"] == 25
    assert report["cwe_top_25"]["covered_count"] >= 18
    assert report["ai_web_cwes"]["covered_count"] == report["ai_web_cwes"]["total"]


def test_external_benchmark_adapters_score_accurately(tmp_path):
    # 1. OWASP Benchmark v1.2 layout
    owasp_dir = tmp_path / "owasp"
    (owasp_dir / "src").mkdir(parents=True)
    (owasp_dir / "expectedresults-1.2.csv").write_text(
        "# test name, category, real vulnerability, cwe\n"
        "BenchmarkTest0001,sqli,true,89\n"
        "BenchmarkTest0002,sqli,false,89\n",
        encoding="utf-8",
    )
    (owasp_dir / "src" / "BenchmarkTest0001.py").write_text(
        "def h(req, cur):\n    cur.execute(f\"SELECT * FROM u WHERE id = '{req.args['id']}'\")\n",
        encoding="utf-8",
    )
    (owasp_dir / "src" / "BenchmarkTest0002.py").write_text(
        "def h(req, cur):\n    cur.execute('SELECT * FROM u WHERE id = %s', (req.args['id'],))\n",
        encoding="utf-8",
    )
    m_owasp = external.evaluate_cases(external.load_owasp_benchmark(owasp_dir))
    assert (m_owasp["tp"], m_owasp["fp"], m_owasp["tn"], m_owasp["fn"]) == (1, 0, 1, 0)
    assert m_owasp["youden_index"] == 1.0

    # 2. SATE IV Juliet layout
    juliet_dir = tmp_path / "juliet" / "CWE78_OS_Command_Injection"
    juliet_dir.mkdir(parents=True)
    (juliet_dir / "cmd_bad.py").write_text("import os\ndef f(x):\n    os.system('ls ' + x)\n", encoding="utf-8")
    (juliet_dir / "cmd_goodG2B.py").write_text("import subprocess\ndef f(x):\n    subprocess.run(['ls', x], check=True)\n", encoding="utf-8")
    m_juliet = external.evaluate_cases(external.load_juliet_suite(tmp_path / "juliet"))
    assert (m_juliet["tp"], m_juliet["fp"], m_juliet["tn"], m_juliet["fn"]) == (1, 0, 1, 0)

    # 3. FormAI JSON layout
    formai_file = tmp_path / "formai.json"
    formai_file.write_text(json.dumps([
        {"id": "1", "language": "python", "code": "import pickle\ndef f(d): return pickle.loads(d)\n", "vulnerabilities": ["CWE-502"]},
        {"id": "2", "language": "python", "code": "import json\ndef f(d): return json.loads(d)\n", "vulnerabilities": []},
    ]), encoding="utf-8")
    m_formai = external.evaluate_cases(external.load_formai_dataset(formai_file))
    assert (m_formai["tp"], m_formai["fp"], m_formai["tn"], m_formai["fn"]) == (1, 0, 1, 0)

    # 4. JSONL layout (MultiAIGCD / KodCode / The Stack)
    jsonl_file = tmp_path / "kodcode.jsonl"
    jsonl_file.write_text(
        json.dumps({"id": "k1", "language": "python", "content": "def f(x): return eval(x)\n", "vulnerable": True}) + "\n"
        + json.dumps({"id": "k2", "language": "python", "content": "import ast\ndef f(x): return ast.literal_eval(x)\n", "vulnerable": False}) + "\n"
        + json.dumps({"id": "k3", "language": "python", "content": "x = 1 + 2\n"}) + "\n",
        encoding="utf-8",
    )
    m_jsonl = external.evaluate_cases(external.load_jsonl_dataset(jsonl_file, name="kodcode"))
    assert (m_jsonl["tp"], m_jsonl["fp"], m_jsonl["tn"], m_jsonl["fn"]) == (1, 0, 1, 0)
    assert m_jsonl["unlabeled_cases"] == 1 and m_jsonl["unlabeled_flagged"] == 0
