import asyncio
import json

import httpx
import pytest

import scanner.dependencies as deps

LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "app", "version": "1.0.0"},
    "node_modules/lodash": {"version": "4.17.15"},
    "node_modules/a/node_modules/@scope/b": {"version": "2.0.0"},
    "node_modules/linked": {"link": True},
}})


def test_lockfiles_old_and_new():
    found, loose = deps.parse_manifest("web/package-lock.json", LOCK)
    assert found == {("npm", "lodash", "4.17.15"), ("npm", "@scope/b", "2.0.0")} and loose == 0
    old = json.dumps({"dependencies": {"x": {"version": "1.2.3", "dependencies": {"y": {"version": "0.1.0"}}}}})
    assert deps.parse_manifest("package-lock.json", old)[0] == {("npm", "x", "1.2.3"), ("npm", "y", "0.1.0")}


def test_ranges_are_counted_not_guessed():
    manifest = json.dumps({"dependencies": {"react": "^18.2.0", "left-pad": "1.3.0"}})
    assert deps.parse_manifest("package.json", manifest) == ({("npm", "left-pad", "1.3.0")}, 1)


def test_requirements():
    text = "# c\nJinja2==2.10  # x\nuvicorn[standard]==0.30.1; python_version>'3'\nflask>=2\n-r other.txt\n"
    found, loose = deps.parse_manifest("requirements.txt", text)
    assert found == {("PyPI", "Jinja2", "2.10"), ("PyPI", "uvicorn", "0.30.1")} and loose == 1


def test_a_lockfile_replaces_the_package_json_beside_it():
    paths = ["package.json", "package-lock.json", "api/package.json", "requirements.txt", "src/a.js"]
    assert deps.choose_manifests(paths) == ["package-lock.json", "requirements.txt", "api/package.json"]


def advisory(vuln_id, aliases, severity=None, fixed="4.17.21"):
    return {"id": vuln_id, "aliases": aliases, "summary": f"Flaw {vuln_id}",
            "database_specific": {"severity": severity} if severity else {},
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}


def check(monkeypatch, tmp_path, vulns, advisories, kev=("CVE-2000-1",), fail=()):
    monkeypatch.setenv("KEV_CACHE", str(tmp_path / "kev.json"))

    def handler(request):
        url = str(request.url)
        if any(part in url for part in fail):
            return httpx.Response(500)
        if url == deps.OSV_BATCH:
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": v} for v in vulns]} for _ in queries]})
        if url.startswith(deps.OSV_VULN):
            return httpx.Response(200, json=advisories[url.rsplit("/", 1)[1]])
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": c} for c in kev]})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await deps.check_packages(client, [("npm", "lodash", "4.17.15")])

    return asyncio.run(go())


def test_aliases_are_one_finding_with_severity_and_fix(monkeypatch, tmp_path):
    result = check(monkeypatch, tmp_path, ["GHSA-a", "OTHER-b"], {
        "GHSA-a": advisory("GHSA-a", ["CVE-2021-1"], "HIGH"),
        "OTHER-b": advisory("OTHER-b", ["CVE-2021-1"]),
    })
    [finding] = result["findings"]
    assert finding["severity"] == "high" and "4.17.21" in finding["fix_code"]
    assert finding["actively_exploited"] is False


def test_exploited_flaws_are_critical(monkeypatch, tmp_path):
    result = check(monkeypatch, tmp_path, ["GHSA-a"], {"GHSA-a": advisory("GHSA-a", ["CVE-2000-1"], "LOW")})
    [finding] = result["findings"]
    assert finding["severity"] == "critical" and finding["title"].startswith("[Actively exploited]")


def test_a_failed_lookup_is_never_reported_as_clean(monkeypatch, tmp_path):
    result = check(monkeypatch, tmp_path, [], {}, fail=("querybatch",))
    assert result["status"] == "failed" and result["checked"] == 0


def test_findings_survive_an_unavailable_exploited_list(monkeypatch, tmp_path):
    result = check(monkeypatch, tmp_path, ["GHSA-a"], {"GHSA-a": advisory("GHSA-a", [], "HIGH")},
                   fail=("cisa.gov",))
    assert len(result["findings"]) == 1 and result["exploited_list_available"] is False


@pytest.mark.parametrize("fail,expected", [((), "ok"), (("querybatch",), "failed")])
def test_repository_scan_reports_dependency_status(monkeypatch, tmp_path, fail, expected):
    import scanner.repo_scanner as repo_scanner

    monkeypatch.setenv("KEV_CACHE", str(tmp_path / "kev.json"))

    def handler(request):
        host, path = request.url.host, request.url.path
        if host == "api.github.com":
            return httpx.Response(200, json={"tree": [{"type": "blob", "path": "package-lock.json", "size": 9}]})
        if host == "raw.githubusercontent.com":
            return httpx.Response(200, text=LOCK)
        if any(part in path for part in fail):
            return httpx.Response(500)
        if path.endswith("querybatch"):
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [{} for _ in queries]})
        return httpx.Response(404)

    real = repo_scanner.GuardedAsyncClient
    monkeypatch.setattr(repo_scanner, "GuardedAsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    result = asyncio.run(repo_scanner.scan_repo("o/r"))
    assert result["dependency_check"] == expected
