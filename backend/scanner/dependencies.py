"""
Known vulnerabilities in a project's dependencies.

Package names and versions are looked up in OSV (https://osv.dev) at scan time,
so answers are current. Matches on CISA's Known Exploited Vulnerabilities list
(refreshed daily) are marked as actively exploited.
"""
import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

try:
    import httpx
    _HTTP_ERRORS: Tuple[type, ...] = (httpx.HTTPError, ValueError, KeyError, TypeError)
except ImportError:  # pragma: no cover - CLI fallback when httpx is not installed
    httpx = None  # type: ignore[assignment]
    _HTTP_ERRORS = (OSError, ValueError, KeyError, TypeError)

from utils.logger import get_logger

logger = get_logger(__name__)

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MAX_AGE = 24 * 3600

NPM_LOCKFILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml")
MANIFESTS = (
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "package.json",
    "requirements.txt", "poetry.lock", "Pipfile.lock", "go.mod", "Cargo.lock",
)
MAX_PACKAGES = 1000
MAX_ADVISORIES = 150

Package = Tuple[str, str, str]  # (ecosystem, name, version)

_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)$")
_GO_REQ = re.compile(r"^(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)\s+(v\d+\.\d+\.\d+(?:-[0-9A-Za-z.+_-]+)?)\b")


# ---------------------------------------------------------------- manifests

def _from_lock(data: dict) -> set:
    found = set()
    for path, info in (data.get("packages") or {}).items():  # lockfile v2 and v3
        if "node_modules/" not in path or not isinstance(info, dict) or info.get("link"):
            continue
        name = info.get("name") or path.rsplit("node_modules/", 1)[1]
        if info.get("version"):
            found.add(("npm", name, info["version"]))
    if found:
        return found

    def walk(deps: dict):  # lockfile v1
        for name, info in deps.items():
            if isinstance(info, dict):
                if _EXACT.match(str(info.get("version", ""))):
                    found.add(("npm", name, info["version"]))
                walk(info.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return found


def _from_yarn_lock(text: str) -> set:
    found = set()
    current_names: List[str] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            header = raw.rstrip().rstrip(":")
            current_names = []
            if header == "__metadata":
                continue
            for part in header.split(","):
                spec = part.strip().strip("\"'")
                at = spec.find("@", 1)
                if at > 0:
                    current_names.append(spec[:at])
        elif current_names:
            m = re.match(r"^\s+version(?:\s*:\s*|\s+)\"?([^\s\"]+)\"?", raw)
            if m and _EXACT.match(m.group(1)):
                ver = m.group(1).lstrip("v")
                for pkg_name in current_names:
                    found.add(("npm", pkg_name, ver))
                current_names = []
    return found


def _from_pnpm_lock(text: str) -> set:
    found = set()
    in_packages = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw[0].isspace():
            in_packages = stripped.startswith("packages:")
            continue
        if not in_packages:
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent <= 4 and stripped.endswith(":"):
            key = stripped[:-1].strip("\"'")
            key = key.lstrip("/").split("(", 1)[0]
            if "@" in key and not key.startswith("@") or key.count("@") >= 2:
                name, ver = key.rsplit("@", 1)
                if name and _EXACT.match(ver):
                    found.add(("npm", name, ver.lstrip("v")))
            elif "/" in key:
                parts = key.rsplit("/", 1)
                if len(parts) == 2 and _EXACT.match(parts[1]):
                    found.add(("npm", parts[0], parts[1].lstrip("v")))
    return found


def _from_toml_lock(text: str, ecosystem: str) -> set:
    found = set()
    name: Optional[str] = None
    version: Optional[str] = None
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped == "[[package]]":
            if name and version and _EXACT.match(version):
                found.add((ecosystem, name, version))
            name, version = None, None
            continue
        m_name = re.match(r'^name\s*=\s*"([^"]+)"', stripped)
        if m_name:
            name = m_name.group(1)
            continue
        m_ver = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
        if m_ver:
            version = m_ver.group(1)
    if name and version and _EXACT.match(version):
        found.add((ecosystem, name, version))
    return found


def _from_go_mod(text: str) -> Tuple[set, int]:
    found = set()
    unresolved = 0
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if in_block or line.startswith("require "):
            m = _GO_REQ.match(line)
            if m:
                found.add(("Go", m.group(1), m.group(2)))
            elif not line.startswith("require "):
                unresolved += 1
    return found, unresolved


def parse_manifest(filename: str, text: str) -> Tuple[set, int]:
    """Return (exactly versioned packages, number of entries without an exact version)."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    found: set = set()
    unresolved = 0
    if base == "requirements.txt":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].split(";", 1)[0].split(" --", 1)[0].strip().rstrip("\\").strip()
            if not line or line.startswith("-"):
                continue
            match = _PIN.match(line)
            if match and "*" not in match.group(2):
                found.add(("PyPI", match.group(1), match.group(2)))
            else:
                unresolved += 1
        return found, unresolved
    if base == "yarn.lock":
        return _from_yarn_lock(text), 0
    if base == "pnpm-lock.yaml":
        return _from_pnpm_lock(text), 0
    if base == "poetry.lock":
        return _from_toml_lock(text, "PyPI"), 0
    if base == "Cargo.lock":
        return _from_toml_lock(text, "crates.io"), 0
    if base == "go.mod":
        return _from_go_mod(text)

    data = json.loads(text)
    if base == "package-lock.json":
        return _from_lock(data), 0
    if base == "Pipfile.lock":
        for section in ("default", "develop"):
            for name, info in (data.get(section) or {}).items():
                if isinstance(info, dict):
                    spec = str(info.get("version", "")).lstrip("=").strip()
                    if _EXACT.match(spec):
                        found.add(("PyPI", name, spec))
                    elif spec:
                        unresolved += 1
        return found, unresolved
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            # A range such as ^1.2.0 does not say which version is installed
            if isinstance(spec, str) and _EXACT.match(spec):
                found.add(("npm", name, spec.lstrip("v")))
            else:
                unresolved += 1
    return found, unresolved


def choose_manifests(paths: List[str]) -> List[str]:
    """A lockfile replaces the package.json next to it."""
    normed = [p.replace("\\", "/") for p in paths]
    chosen = [p for p in normed if p.rsplit("/", 1)[-1] in MANIFESTS]
    locked = {
        p.rsplit("/", 1)[0] if "/" in p else ""
        for p in chosen if p.rsplit("/", 1)[-1] in NPM_LOCKFILES
    }
    return sorted(
        (p for p in chosen
         if not (p.rsplit("/", 1)[-1] == "package.json" and (p.rsplit("/", 1)[0] if "/" in p else "") in locked)),
        key=lambda p: (p.count("/"), p),
    )


# ---------------------------------------------------------------- CISA list

def _kev_path() -> Path:
    return Path(os.getenv("KEV_CACHE") or Path(__file__).resolve().parent.parent / "data" / "kev.json")


async def exploited_cves(client: Any) -> Optional[set]:
    """CVE ids known to be exploited, or None if the list was never obtained."""
    path = _kev_path()
    cached = None
    if path.exists():
        try:
            cached = set(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            cached = None
        if cached is not None and time.time() - path.stat().st_mtime < KEV_MAX_AGE:
            return cached
    try:
        res = await client.get(KEV_URL)
        res.raise_for_status()
        ids = {v["cveID"] for v in res.json()["vulnerabilities"]}
    except (*_HTTP_ERRORS, OSError) as e:
        logger.warning(f"Could not refresh the exploited-vulnerability list: {e}")
        return cached  # an old list is better than none
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(sorted(ids)), encoding="utf-8")
    os.replace(tmp, path)
    return ids


# ---------------------------------------------------------------- OSV

async def _matches(client: Any, packages: List[Package]) -> Dict[Package, List[str]]:
    result: Dict[Package, List[str]] = {}
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        res = await client.post(OSV_BATCH, json={"queries": [
            {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]})
        res.raise_for_status()
        answers = res.json()["results"]
        if len(answers) != len(chunk):
            raise ValueError("OSV returned an incomplete answer")
        for package, answer in zip(chunk, answers):
            ids = [v["id"] for v in answer.get("vulns", [])]
            if ids:
                result[package] = ids
    return result


async def _advisories(client: Any, ids: List[str]) -> Dict[str, dict]:
    semaphore = asyncio.Semaphore(8)

    async def one(vuln_id: str):
        async with semaphore:
            try:
                res = await client.get(OSV_VULN + vuln_id)
                res.raise_for_status()
                return vuln_id, res.json()
            except (*_HTTP_ERRORS, OSError):
                return vuln_id, {}  # still reported, just without details

    return dict(await asyncio.gather(*(one(i) for i in ids)))


_LEVELS = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}


def _numbers(version: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", version.split("+")[0])[:4])


def _fixed_version(advisory: dict, ecosystem: str, name: str, version: str) -> Optional[str]:
    """The lowest listed fix that is newer than the installed version."""
    fixes = [
        event["fixed"]
        for affected in advisory.get("affected", [])
        if affected.get("package", {}).get("ecosystem") == ecosystem
        and affected.get("package", {}).get("name", "").lower() == name.lower()
        for rng in affected.get("ranges", []) if rng.get("type") != "GIT"
        for event in rng.get("events", []) if "fixed" in event
    ]
    newer = [f for f in fixes if _numbers(f) > _numbers(version)]
    return min(newer, key=_numbers) if newer else None


def _group(ids: List[str], advisories: Dict[str, dict]) -> List[List[str]]:
    """OSV can list one flaw under several ids; join those that share an alias."""
    groups: List[Tuple[set, List[str]]] = []
    for vuln_id in ids:
        names = {vuln_id, *advisories.get(vuln_id, {}).get("aliases", [])}
        members = [vuln_id]
        for group in [g for g in groups if g[0] & names]:
            names |= group[0]
            members = group[1] + members
            groups.remove(group)
        groups.append((names, members))
    return [members for _, members in groups]


def _finding(package: Package, members: List[str], advisories: Dict[str, dict], exploited: Optional[set]) -> Dict[str, Any]:
    ecosystem, name, version = package
    details = [advisories.get(m, {}) for m in members]
    names = set(members).union(*(set(d.get("aliases", [])) for d in details))
    cves = sorted(n for n in names if n.startswith("CVE-"))
    levels = [_LEVELS.get(str(d.get("database_specific", {}).get("severity", "")).upper()) for d in details]
    rated = max((l for l in levels if l), key=_RANK.get, default=None)
    summary = next((d["summary"] for d in details if d.get("summary")), "Known vulnerability")
    fixes = [f for f in (_fixed_version(d, ecosystem, name, version) for d in details) if f]
    fixed = max(fixes, key=_numbers) if fixes else None
    in_kev = bool(exploited and set(cves) & exploited)
    # OpenSSF "MAL-" records (and GitHub malware advisories) mean the package is confirmed malicious. They
    # carry no severity rating, so without this a worm-infected version was shown as a Medium and never blocked.
    malicious = any(str(m).startswith("MAL-") for m in names) or bool(re.match(r"(?:malware|malicious code) in\b", summary, re.IGNORECASE))
    label = cves[0] if cves else members[0]
    if malicious:
        return {
            "id": f"dep:{ecosystem}:{name}@{version}:{label}",
            "title": f"[Malicious package] {name} {version}: {summary}",
            "severity": "critical",
            "category": "Malicious Dependency",
            "technical_detail": f"{', '.join(sorted(names))} reports that {ecosystem} package {name} {version} contains malware.",
            "business_impact": ("This version steals credentials and tokens from any machine or CI job that installs it. "
                                "Treat every secret those machines could read as compromised."),
            "evidence": f"{name}=={version}  https://osv.dev/vulnerability/{members[0]}",
            "fix_available": True,
            "fix_code": f"Remove {name} {version}, install a clean version, and rotate every credential on machines that installed it.",
            "actively_exploited": True,
        }
    return {
        "id": f"dep:{ecosystem}:{name}@{version}:{label}",
        "title": f"{'[Actively exploited] ' if in_kev else ''}{name} {version}: {summary}",
        "severity": "critical" if in_kev else rated or "medium",
        "category": "Vulnerable Dependency",
        "technical_detail": (
            f"{', '.join(sorted(names))} affects {ecosystem} package {name} {version}."
            + ("" if rated else " The advisory gives no severity rating; shown as medium.")
        ),
        "business_impact": (
            "Attackers are known to be using this flaw now (CISA KEV list)." if in_kev
            else "A published flaw in code your project depends on."
        ),
        "evidence": f"{name}=={version}  https://osv.dev/vulnerability/{members[0]}",
        "fix_available": bool(fixed),
        "fix_code": f"Upgrade {name} to {fixed} or later." if fixed else None,
        "actively_exploited": in_kev,
    }


async def check_packages(client: Any, packages: List[Package]) -> Dict[str, Any]:
    """
    status "ok": every listed package was looked up.
    status "failed": the lookup did not complete, so nothing can be called safe.
    """
    packages = sorted(packages)
    skipped = max(len(packages) - MAX_PACKAGES, 0)
    packages = packages[:MAX_PACKAGES]
    result = {"status": "ok", "checked": 0, "skipped": skipped, "findings": [],
              "exploited_list_available": True}
    if not packages:
        return result
    try:
        matches = await _matches(client, packages)
    except (*_HTTP_ERRORS, OSError) as e:
        logger.warning(f"OSV lookup failed: {e}")
        return {**result, "status": "failed"}
    result["checked"] = len(packages)
    if not matches:
        return result

    ids = sorted({i for found in matches.values() for i in found})
    advisories = await _advisories(client, ids[:MAX_ADVISORIES])
    exploited = await exploited_cves(client)
    result["exploited_list_available"] = exploited is not None
    for package, found in matches.items():
        for members in _group(found, advisories):
            result["findings"].append(_finding(package, members, advisories, exploited))
    return result


class _UrllibResponse:
    def __init__(self, status: int, body: bytes):
        self.status_code = status
        self._body = body

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise OSError(f"HTTP {self.status_code}")

    def json(self) -> Any:
        return json.loads(self._body.decode("utf-8"))


class _UrllibClient:
    """Minimal stdlib async HTTP client fallback when httpx is not installed."""

    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout

    def _request_sync(self, url: str, data: Optional[bytes] = None) -> _UrllibResponse:
        headers = {"User-Agent": "VibeSecurity-CLI"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return _UrllibResponse(resp.status, resp.read())
        except urllib.error.HTTPError as he:
            return _UrllibResponse(he.code, he.read() or b"")

    async def get(self, url: str) -> _UrllibResponse:
        return await asyncio.to_thread(self._request_sync, url, None)

    async def post(self, url: str, json: Any = None) -> _UrllibResponse:
        import json as _json
        payload = _json.dumps(json).encode("utf-8") if json is not None else None
        return await asyncio.to_thread(self._request_sync, url, payload)


def check_packages_sync(packages: List[Package], timeout: float = 15.0) -> Dict[str, Any]:
    """Run check_packages synchronously, using httpx when available or stdlib urllib otherwise."""
    async def _run():
        if httpx is not None:
            async with httpx.AsyncClient(timeout=timeout) as client:
                return await check_packages(client, packages)
        return await check_packages(_UrllibClient(timeout=timeout), packages)

    return asyncio.run(_run())


def extract_direct_packages(filename: str, text: str) -> set:
    """Extract direct package names from requirements.txt or package.json for slopsquatting checks."""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    found: set = set()
    if base == "requirements.txt":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].split(";", 1)[0].split(" --", 1)[0].strip().rstrip("\\").strip()
            if not line or line.startswith(("-", "http://", "https://", "git+")):
                continue
            pkg_name = re.split(r"[=<>!~;\[\s]", line, maxsplit=1)[0].strip()
            if pkg_name and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", pkg_name):
                found.add(("PyPI", pkg_name))
        return found

    if base == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return found
        if not isinstance(data, dict):
            return found
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in (data.get(section) or {}).items():
                spec_str = str(spec).strip().lower()
                if not name or name.startswith("@"):
                    continue  # skip scoped packages (may be private registries returning 404 publicly)
                if spec_str.startswith(("file:", "workspace:", "link:", "http:", "https:", "git+", "git://")):
                    continue
                found.add(("npm", name))
    return found


async def check_slopsquatting(client: Any, direct_packages: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Verify direct npm/PyPI package names exist publicly (detects LLM slopsquatting / hallucinated packages)."""
    items = sorted(set(direct_packages))[:100]
    if not items:
        return {"status": "ok", "checked": 0, "findings": []}

    semaphore = asyncio.Semaphore(8)

    async def _probe(eco: str, name: str):
        url = (
            f"https://pypi.org/pypi/{quote(name, safe='')}/json"
            if eco == "PyPI"
            else f"https://registry.npmjs.org/{quote(name, safe='')}"
        )
        async with semaphore:
            try:
                res = await client.get(url)
                return eco, name, res.status_code, url
            except (*_HTTP_ERRORS, OSError):
                return eco, name, None, url

    outcomes = await asyncio.gather(*(_probe(e, n) for e, n in items))
    findings: List[Dict[str, Any]] = []
    checked = 0
    for eco, name, status, url in outcomes:
        if status is not None:
            checked += 1
        if status == 404:
            findings.append({
                "id": f"dep:slopsquatting:{eco}:{name}",
                "title": f"Unregistered / Potential Slopsquatting Package '{name}' ({eco})",
                "severity": "high",
                "category": "Supply Chain / Slopsquatting",
                "cwe": "CWE-829",
                "technical_detail": (
                    f"{eco} package '{name}' returned HTTP 404 from the public registry. "
                    "LLMs frequently hallucinate non-existent package names that attackers pre-register (slopsquatting)."
                ),
                "business_impact": (
                    "Installing an AI-hallucinated package name lets attackers who registered that name execute "
                    "arbitrary code on developer machines and CI runners."
                ),
                "evidence": f"{eco}:{name} -> 404 ({url})",
                "fix_code": f"Confirm '{name}' is not an AI hallucination and replace it with a verified package.",
                "actively_exploited": False,
            })
    return {"status": "ok", "checked": checked, "findings": findings}


def check_slopsquatting_sync(direct_packages: List[Tuple[str, str]], timeout: float = 6.0) -> Dict[str, Any]:
    """Synchronously check direct npm/PyPI packages against public registries for 404 hallucinations."""
    async def _run():
        if httpx is not None:
            async with httpx.AsyncClient(timeout=timeout) as client:
                return await check_slopsquatting(client, direct_packages)
        return await check_slopsquatting(_UrllibClient(timeout=timeout), direct_packages)

    return asyncio.run(_run())


# Flaws attackers are using right now in very common packages. Checked from the lockfile alone, so a
# scan still blocks them when OSV cannot be reached.
_REACT_SERVER_PACKAGES = ("react-server-dom-webpack", "react-server-dom-parcel", "react-server-dom-turbopack")
_REACT2SHELL_AFFECTED = {"19.0.0", "19.1.0", "19.1.1", "19.2.0"}
_NEXT_FIXED = ((12, 3, 5), (13, 5, 9), (14, 2, 25), (15, 2, 3))


def _next_middleware_bypass(version: str) -> bool:
    """Next.js before 12.3.5, 13.5.9, 14.2.25 and 15.2.3 (CVE-2025-29927, x-middleware-subrequest header)."""
    nums = _numbers(version)[:3]
    if len(nums) < 3 or "-" in version.split("+")[0]:
        return False
    major = nums[0]
    for fixed in _NEXT_FIXED:
        if fixed[0] == major:
            return nums < fixed
    return major < 12


def offline_exploited_findings(packages: List[Package]) -> List[Dict[str, Any]]:
    out = []
    for ecosystem, name, version in packages:
        if ecosystem != "npm":
            continue
        cve = fixed = ""
        if name in _REACT_SERVER_PACKAGES and version in _REACT2SHELL_AFFECTED:
            cve, fixed = "CVE-2025-55182", "19.0.1, 19.1.2 or 19.2.1"
            summary = "React2Shell: unauthenticated remote code execution in React Server Components"
        elif name == "next" and _next_middleware_bypass(version):
            cve, fixed = "CVE-2025-29927", "12.3.5, 13.5.9, 14.2.25 or 15.2.3 (or later in your major version)"
            summary = "Next.js middleware authorization bypass with the x-middleware-subrequest header"
        else:
            continue
        out.append({
            "id": f"dep:{ecosystem}:{name}@{version}:{cve}",
            "title": f"[Actively exploited] {name} {version}: {summary}",
            "severity": "critical",
            "category": "Vulnerable Dependency",
            "technical_detail": f"{cve} affects npm package {name} {version}. Found without a network lookup.",
            "business_impact": "Attackers are known to be using this flaw now (CISA KEV list).",
            "evidence": f"{name}=={version}  https://nvd.nist.gov/vuln/detail/{cve}",
            "fix_available": True,
            "fix_code": f"Upgrade {name} to {fixed}.",
            "actively_exploited": True,
        })
    return out
