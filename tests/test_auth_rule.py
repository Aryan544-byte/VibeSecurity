from scanner.code_analyzer import analyze_api_route


def ids(code):
    return {f["id"] for f in analyze_api_route(code)}


def test_unprotected_routes_are_still_flagged():
    assert "api_no_auth" in ids('@router.post("/delete-user")\nasync def delete_user(payload): pass')
    assert "api_no_auth" in ids("export default async function handler(req, res) {}")
    assert "api_no_auth" in ids('@app.get("/")\ndef a(): pass\n@app.get("/admin")\ndef b(): pass')


def test_protected_and_probe_only_files_are_not_flagged():
    assert "api_no_auth" not in ids("export default function Pricing() { return null; }")
    assert "api_no_auth" not in ids('@router.post("/x", dependencies=[Depends(require_admin)])\ndef x(): pass')
    assert "api_no_auth" not in ids('@app.get("/")\nasync def root(): return {}')
    assert "api_no_auth" not in ids("async def _check_request(request): pass")
