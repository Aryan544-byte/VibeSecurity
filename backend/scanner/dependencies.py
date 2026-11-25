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
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from utils.logger import get_logger

logger = get_logger(__name__)

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MAX_AGE = 24 * 3600

MANIFESTS = ("package-lock.json", "package.json", "requirements.txt")
MAX_PACKAGES = 1000
MAX_ADVISORIES = 150

Package = Tuple[str, str, str]  # (ecosystem, name, version)

_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)$")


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


def parse_manifest(filename: str, text: str) -> Tuple[set, int]:
    """Return (exactly versioned packages, number of entries without an exact version)."""
    base = filename.rsplit("/", 1)[-1]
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

    data = json.loads(text)
    if base == "package-lock.json":
        return _from_lock(data), 0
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
    chosen = [p for p in paths if p.rsplit("/", 1)[-1] in MANIFESTS]
    locked = {p.rsplit("/", 1)[0] if "/" in p else "" for p in chosen if p.endswith("package-lock.json")}
    return sorted(
        (p for p in chosen
         if not (p.rsplit("/", 1)[-1] == "package.json" and (p.rsplit("/", 1)[0] if "/" in p else "") in locked)),
        key=lambda p: (p.count("/"), p),
    )


# ---------------------------------------------------------------- CISA list

def _kev_path() -> Path:
    return Path(os.getenv("KEV_CACHE") or Path(__file__).resolve().parent.parent / "data" / "kev.json")


async def exploited_cves(client: httpx.AsyncClient) -> Optional[set]:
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
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
        logger.warning(f"Could not refresh the exploited-vulnerability list: {e}")
        return cached  # an old list is better than none
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(sorted(ids)), encoding="utf-8")
    os.replace(tmp, path)
    return ids


# ---------------------------------------------------------------- OSV

async def _matches(client: httpx.AsyncClient, packages: List[Package]) -> Dict[Package, List[str]]:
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


async def _advisories(client: httpx.AsyncClient, ids: List[str]) -> Dict[str, dict]:
    semaphore = asyncio.Semaphore(8)

    async def one(vuln_id: str):
        async with semaphore:
            try:
                res = await client.get(OSV_VULN + vuln_id)
                res.raise_for_status()
                return vuln_id, res.json()
            except (httpx.HTTPError, ValueError):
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
    label = cves[0] if cves else members[0]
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


async def check_packages(client: httpx.AsyncClient, packages: List[Package]) -> Dict[str, Any]:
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
    except (httpx.HTTPError, ValueError, KeyError) as e:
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
