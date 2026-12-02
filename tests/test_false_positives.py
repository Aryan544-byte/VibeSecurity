"""
Code that is widely used and safe must not be blocked, and the same patterns used
dangerously must still be caught. Each case here came from scanning real open-source
libraries (FastAPI, Starlette, httpx, redis, zod, TanStack Query) as if they were
someone's repository.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import cli  # noqa: E402
from scanner.code_analyzer import analyze_api_route  # noqa: E402
from scanner.secret_scanner import scan_for_secrets  # noqa: E402


def ids(code):
    return {f["id"] for f in analyze_api_route(code)}


def secret_ids(code):
    return {f["pattern_id"] for f in scan_for_secrets(code, "app.py")}


# ---- safe code that used to be blocked -------------------------------------

def test_pyjwt_decode_with_algorithms_is_verified_and_not_flagged():
    assert "jwt_decode_no_verify" not in ids('payload = jwt.decode(token, SECRET, algorithms=["HS256"])')


def test_route_example_inside_a_docstring_is_not_a_route():
    code = 'def f():\n    """\n    Use it like:\n    @app.get("/items/")\n    async def items(): ...\n    """\n    return 1\n'
    assert "api_no_auth" not in ids(code)


def test_framework_internal_functions_are_not_routes():
    assert "api_no_auth" not in ids("async def http_exception_handler(request: Request, exc: HTTPException):\n    return 1\n")
    assert "api_no_auth" not in ids("async def call_next(request: Request) -> Response:\n    return 1\n")
    assert "api_no_auth" not in ids("def get(self):\n    return self.router.get(path, response_model=m)\n")


def test_md5_for_etag_or_digest_auth_is_not_password_hashing():
    assert "md5_password_hashing" not in ids("etag = hashlib.md5(data, usedforsecurity=False).hexdigest()")
    assert "md5_password_hashing" not in ids("# RFC 7616 digest auth\nh = hashlib.md5(a1)\npassword = self.password\n")
    assert "md5_password_hashing" not in ids("cache_key = hashlib.md5(url.encode()).hexdigest()")


def test_comparing_a_signal_is_not_a_timing_attack():
    assert "timing_unsafe_secret_compare" not in ids("if self.should_exit and sig == signal.SIGINT:\n    stop()\n")


def test_prototype_rule_ignores_names_that_only_start_with_query_and_defensive_code():
    assert "prototype_pollution" not in ids("Object.assign(result, queryDefault.defaultOptions)")
    assert "prototype_pollution" not in ids('if (k === "__proto__") continue;\n// out["__proto__"] = v would hit the setter')


def test_tls_option_in_a_library_branch_is_not_flagged_but_unconditional_is():
    gated = "if self.verify_tls:\n    ctx = make()\nelse:\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n"
    assert "disabled_ssl_verification" not in ids(gated)
    assert "disabled_ssl_verification" in ids("ctx = ssl.create_default_context()\nctx.check_hostname = False\n")


def test_documentation_database_urls_are_not_leaked_credentials():
    assert "database_connection_string" not in secret_ids("db='postgres://user:pass@localhost:5432/foobar'")
    assert "database_connection_string" not in secret_ids("redis://[[username]:[password]]@localhost:6379/0")


# ---- the same patterns used dangerously are still caught -------------------

def test_real_problems_are_still_caught():
    assert "md5_password_hashing" in ids("h = hashlib.md5(password.encode()).hexdigest()")
    assert "md5_password_hashing" in ids("crypto.createHash('md5').update(password).digest('hex')")
    assert "jwt_decode_no_verify" in ids("const p = jwt.decode(token)")
    assert "jwt_signature_disabled" in ids('jwt.decode(token, options={"verify_signature": False})')
    assert "timing_unsafe_secret_compare" in ids("if (signature === expectedSignature) { ok() }")
    assert "prototype_pollution" in ids("Object.assign(config, req.body)")
    assert "prototype_pollution" in ids("Object.assign(target, body)")
    assert "prototype_pollution" in ids("obj['__proto__'] = payload")
    assert "disabled_ssl_verification" in ids("r = requests.get(url, verify=False)")
    assert "api_no_auth" in ids("app.get('/users', (req, res) => { res.json(db.all()) })")
    assert "api_no_auth" in ids("@app.post('/pay')\nasync def pay(request: Request):\n    return {}\n")
    assert "api_no_auth" in ids("export default async function handler(req, res) { res.json({}) }")


def test_real_database_credentials_are_still_caught_even_when_the_password_is_weak():
    assert "database_connection_string" in secret_ids('DB="postgres://admin:S3cretPw99@prod-db.internal:5432/app"')
    assert "database_connection_string" in secret_ids('DB="postgres://admin:password@prod-db.internal/app"')


# ---- reviewed-and-accepted marker ------------------------------------------

def test_accept_marker_names_rule_ids_and_a_bare_marker_does_nothing():
    assert cli._accepted_rule_ids("# vibesecurity-ignore: jwt_signature_disabled, md5_password_hashing") == {
        "jwt_signature_disabled", "md5_password_hashing"}
    assert cli._accepted_rule_ids("# vibesecurity-ignore") == set()


def test_accepted_rule_is_dropped_for_that_file_only(tmp_path):
    risky = 'jwt.decode(token, options={"verify_signature": False})\n'
    plain = tmp_path / "a.py"
    plain.write_text(risky)
    marked = tmp_path / "b.py"
    marked.write_text("# vibesecurity-ignore: jwt_signature_disabled\n" + risky)
    assert any(f.get("id") == "jwt_signature_disabled" for f in cli.scan_file(plain))
    assert not any(f.get("id") == "jwt_signature_disabled" for f in cli.scan_file(marked))
