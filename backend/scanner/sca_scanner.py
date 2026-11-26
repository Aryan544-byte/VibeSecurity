"""
sca_scanner.py — Software Composition Analysis
Checks package.json dependencies against OSV.dev (Google's free CVE database)
and tests AWS S3 buckets for open access.
"""

import re
import json
import httpx
from utils.net_guard import GuardedAsyncClient
import asyncio
from typing import List, Dict, Any
from utils.logger import get_logger

logger = get_logger(__name__)

OSV_API = "https://api.osv.dev/v1/query"
OSV_BATCH_API = "https://api.osv.dev/v1/querybatch"


async def run_sca_scan(js_content: str, base_url: str) -> List[Dict[str, Any]]:
    """Master SCA scanner: package.json CVE check + S3 bucket scan."""
    findings = []

    async with GuardedAsyncClient(timeout=10.0, verify=False) as client:
        tasks = [
            scan_package_json_cves(client, base_url),
            scan_s3_buckets(client, js_content),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, list):
                findings.extend(r)

    return findings


# ── Package.json CVE Scan via OSV.dev ─────────────────────────────────────────
async def scan_package_json_cves(client: httpx.AsyncClient, base_url: str) -> List[Dict[str, Any]]:
    """
    1. Fetch exposed /package.json
    2. Extract all dependencies with version ranges
    3. Query OSV.dev batch API for known CVEs
    4. Return findings for each vulnerable package
    """
    findings = []

    # Try to fetch package.json (already detected as exposed by common_path probe)
    pkg_url = base_url.rstrip("/") + "/package.json"
    try:
        res = await client.get(pkg_url, follow_redirects=True)
        if res.status_code != 200:
            return findings

        content = res.text
        # Verify it's actually a package.json
        if '"dependencies"' not in content and '"devDependencies"' not in content:
            return findings

        try:
            pkg_data = res.json()
        except Exception:
            return findings

        # Collect all dependencies
        all_deps = {}
        all_deps.update(pkg_data.get("dependencies", {}))
        all_deps.update(pkg_data.get("devDependencies", {}))

        if not all_deps:
            return findings

        logger.info(f"Found {len(all_deps)} packages in exposed package.json — querying OSV.dev")

        # Build OSV.dev batch query
        queries = []
        dep_list = []
        for pkg_name, version_range in list(all_deps.items())[:50]:  # Max 50 packages
            # Clean version range (remove ^, ~, >=, etc.)
            clean_version = re.sub(r'[^0-9.]', '', version_range)
            if not clean_version or not re.match(r'^\d+\.\d+', clean_version):
                continue
            queries.append({
                "package": {"name": pkg_name, "ecosystem": "npm"},
                "version": clean_version
            })
            dep_list.append((pkg_name, clean_version))

        if not queries:
            return findings

        # Query OSV.dev
        try:
            osv_res = await client.post(
                OSV_BATCH_API,
                json={"queries": queries},
                headers={"Content-Type": "application/json"},
                timeout=15.0
            )

            if osv_res.status_code != 200:
                logger.warning(f"OSV.dev returned {osv_res.status_code}")
                return findings

            osv_data = osv_res.json()
            results_list = osv_data.get("results", [])

            # /v1/querybatch returns minimal {id, modified} objects; hydrate advisory details
            all_ids = sorted({
                v.get("id", "")
                for result in results_list
                for v in result.get("vulns", [])
                if v.get("id")
            })[:60]

            advisories: Dict[str, dict] = {}
            if all_ids:
                sem = asyncio.Semaphore(8)

                async def _fetch_vuln(vid: str):
                    async with sem:
                        try:
                            r = await client.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=8.0)
                            if r.status_code == 200:
                                return vid, r.json()
                        except Exception:
                            pass
                        return vid, {}

                advisories = dict(await asyncio.gather(*(_fetch_vuln(vid) for vid in all_ids)))

            vulnerable_packages = []
            critical_vulns = []
            high_vulns = []

            for i, result in enumerate(results_list):
                if i >= len(dep_list):
                    break
                pkg_name, version = dep_list[i]
                vulns = result.get("vulns", [])
                if not vulns:
                    continue

                # Analyze severity of each vuln
                for vuln in vulns:
                    vuln_id = vuln.get("id", "")
                    detail = advisories.get(vuln_id) or vuln
                    severity = _get_osv_severity(detail)
                    aliases = detail.get("aliases", [])
                    cve_ids = [a for a in aliases if a.startswith("CVE-")]
                    summary = (detail.get("summary") or detail.get("details") or "No summary available")[:120]

                    vuln_info = {
                        "package": pkg_name,
                        "version": version,
                        "vuln_id": vuln_id,
                        "cve": cve_ids[0] if cve_ids else vuln_id,
                        "summary": summary,
                        "severity": severity,
                    }

                    if severity == "critical":
                        critical_vulns.append(vuln_info)
                    elif severity == "high":
                        high_vulns.append(vuln_info)
                    else:
                        vulnerable_packages.append(vuln_info)

            # Generate findings
            if critical_vulns:
                pkg_list = [f"{v['package']}@{v['version']} ({v['cve']})" for v in critical_vulns[:5]]
                findings.append({
                    "id": "sca_critical_cves",
                    "title": f"Critical CVEs in Exposed package.json ({len(critical_vulns)} found)",
                    "severity": "critical",
                    "category": "Vulnerable Dependencies (SCA)",
                    "technical_detail": (
                        f"package.json is publicly accessible at {pkg_url} and contains "
                        f"{len(critical_vulns)} critical severity CVEs in dependencies: "
                        f"{', '.join(pkg_list[:3])}{'...' if len(critical_vulns) > 3 else ''}. "
                        "Verified against OSV.dev (Google's vulnerability database)."
                    ),
                    "business_impact": (
                        "Critical CVEs can lead to Remote Code Execution, authentication bypass, "
                        "or complete server compromise. Attackers use exposed package.json files "
                        "to instantly identify exploitable versions. Update these packages immediately "
                        "and restrict access to package.json in production."
                    ),
                    "location": pkg_url,
                    "evidence": "Critical: " + ", ".join(v["package"] + " (" + v["cve"] + ")" for v in critical_vulns[:3]),
                    "fix_available": True,
                    "fix_code": (
                        "# Update vulnerable packages:\n"
                        + "\n".join([f"npm update {v['package']}" for v in critical_vulns[:5]])
                        + "\n\n# Block package.json in production (nginx):\n"
                        "location ~* package\\.json { deny all; }"
                    ),
                })

            if high_vulns:
                pkg_list = [f"{v['package']}@{v['version']}" for v in high_vulns[:5]]
                findings.append({
                    "id": "sca_high_cves",
                    "title": f"High Severity CVEs in Exposed Dependencies ({len(high_vulns)} found)",
                    "severity": "high",
                    "category": "Vulnerable Dependencies (SCA)",
                    "technical_detail": (
                        f"{len(high_vulns)} high severity CVEs found in packages: "
                        f"{', '.join(pkg_list[:4])}. "
                        "Source: OSV.dev."
                    ),
                    "business_impact": (
                        "High severity CVEs in your dependencies can be exploited by attackers "
                        "who know your package versions from the exposed package.json."
                    ),
                    "location": pkg_url,
                    "evidence": f"High CVEs: {', '.join(pkg_list[:3])}",
                    "fix_available": True,
                    "fix_code": "npm audit fix\nnpm update",
                })

            if vulnerable_packages and not critical_vulns and not high_vulns:
                findings.append({
                    "id": "sca_medium_cves",
                    "title": f"{len(vulnerable_packages)} Known CVEs in Exposed Dependencies",
                    "severity": "medium",
                    "category": "Vulnerable Dependencies (SCA)",
                    "technical_detail": (
                        f"Exposed package.json contains {len(vulnerable_packages)} dependencies "
                        "with known vulnerabilities. Source: OSV.dev."
                    ),
                    "business_impact": (
                        "Known CVEs in dependencies give attackers a head start targeting your application. "
                        "Run npm audit and update dependencies regularly."
                    ),
                    "location": pkg_url,
                    "evidence": f"{len(vulnerable_packages)} vulnerable packages identified",
                    "fix_available": True,
                    "fix_code": "npm audit\nnpm audit fix",
                })

            # Always flag that package.json is exposed (even if no CVEs)
            if not findings and (critical_vulns or high_vulns or vulnerable_packages or queries):
                findings.append({
                    "id": "package_json_exposed",
                    "title": "package.json Exposed — Dependency Map Visible to Attackers",
                    "severity": "medium",
                    "category": "Information Disclosure",
                    "technical_detail": (
                        f"package.json is accessible at {pkg_url}. "
                        f"It lists {len(all_deps)} dependencies with exact version numbers. "
                        "No CVEs found in OSV.dev for this specific set of versions."
                    ),
                    "business_impact": (
                        "Attackers can see your full technology stack and dependency versions, "
                        "making targeted vulnerability research much easier. "
                        "Block access to package.json in production."
                    ),
                    "location": pkg_url,
                    "evidence": f"HTTP 200 with {len(all_deps)} dependencies listed",
                    "fix_available": True,
                    "fix_code": "# Nginx:\nlocation ~* package\\.json { deny all; }\n# Vercel: add to .vercelignore or next.config.js headers",
                })

        except httpx.TimeoutException:
            logger.warning("OSV.dev query timed out")
        except Exception as e:
            logger.error(f"OSV.dev query failed: {e}")

    except Exception as e:
        logger.warning(f"package.json fetch failed: {e}")

    return findings


def _get_osv_severity(vuln: dict) -> str:
    """Extract severity from OSV vulnerability object."""
    db_sev = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if db_sev == "CRITICAL":
        return "critical"
    if db_sev == "HIGH":
        return "high"
    if db_sev in ("MODERATE", "MEDIUM"):
        return "medium"
    if db_sev == "LOW":
        return "low"

    for severity_obj in vuln.get("severity", []):
        score_str = str(severity_obj.get("score", ""))
        vuln_type = str(severity_obj.get("type", ""))
        if "CVSS" in vuln_type:
            # Handle numeric score if present, or high-impact vector heuristic (/C:H/I:H/A:H)
            num_match = re.search(r'\b(\d+\.\d+)\b', score_str)
            if num_match and not score_str.startswith("CVSS:"):
                score = float(num_match.group(1))
                if score >= 9.0:
                    return "critical"
                if score >= 7.0:
                    return "high"
                if score >= 4.0:
                    return "medium"
                return "low"
            if "/AV:N/AC:L/PR:N/UI:N/" in score_str and "/C:H/I:H/A:H" in score_str:
                return "critical"
            if "/C:H/I:H" in score_str or "/C:H/A:H" in score_str:
                return "high"

    return "medium"  # Default


# ── AWS S3 Open Bucket Scanner ────────────────────────────────────────────────
async def scan_s3_buckets(client: httpx.AsyncClient, js_content: str) -> List[Dict[str, Any]]:
    """
    Extract S3 bucket names/URLs from JS bundle and test for public access.
    """
    findings = []

    # Extract S3 bucket names and URLs
    s3_patterns = [
        r'https?://([a-zA-Z0-9\-\.]+)\.s3\.amazonaws\.com',
        r'https?://s3\.amazonaws\.com/([a-zA-Z0-9\-\.]+)',
        r'https?://([a-zA-Z0-9\-\.]+)\.s3\.[a-z0-9\-]+\.amazonaws\.com',
        r's3Bucket["\s]*[:=]["\s]*["\`]([a-zA-Z0-9\-\.]+)["\`]',
        r'Bucket["\s]*[:=]["\s]*["\`]([a-zA-Z0-9\-\.]+)["\`]',
        r'AWS_S3_BUCKET["\s]*[:=]["\s]*["\`]([a-zA-Z0-9\-\.]+)["\`]',
    ]

    found_buckets = set()
    bucket_name_re = re.compile(r'^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$')
    for pattern in s3_patterns:
        matches = re.findall(pattern, js_content)
        for m in matches:
            candidate = m.strip().lower()
            if bucket_name_re.match(candidate) and not candidate.endswith('.com'):
                found_buckets.add(candidate)

    if not found_buckets:
        return findings

    logger.info(f"Found {len(found_buckets)} potential S3 buckets — testing access")

    for bucket in list(found_buckets)[:5]:  # Test max 5 buckets
        # Test bucket listing via REST API
        bucket_url = f"https://s3.amazonaws.com/{bucket}"
        bucket_url_alt = f"https://{bucket}.s3.amazonaws.com"

        for url in [bucket_url, bucket_url_alt]:
            try:
                res = await client.get(url, timeout=8.0)
                if res.status_code == 200:
                    content = res.text
                    # Check for S3 XML listing response
                    if "<ListBucketResult" in content or "<Contents>" in content:
                        # Count objects
                        object_count = content.count("<Key>")
                        findings.append({
                            "id": f"s3_open_bucket_{bucket[:20]}",
                            "title": f"Open AWS S3 Bucket: {bucket}",
                            "severity": "critical",
                            "category": "Open Cloud Storage",
                            "technical_detail": (
                                f"S3 bucket '{bucket}' allows unauthenticated public listing. "
                                f"Approximately {object_count} objects are visible. "
                                f"Bucket URL: {url}"
                            ),
                            "business_impact": (
                                f"All {object_count}+ files in S3 bucket '{bucket}' are downloadable by anyone. "
                                "This commonly exposes: user profile photos, uploaded documents, "
                                "database backups, private keys, and confidential business files. "
                                "This is one of the most common causes of massive data breaches. "
                                "Go to AWS S3 Console → Block Public Access → Enable all 4 settings immediately."
                            ),
                            "location": url,
                            "evidence": f"Unauthenticated ListBucket succeeded, ~{object_count} objects visible",
                            "fix_available": True,
                            "fix_code": (
                                "# AWS CLI — block all public access on bucket:\n"
                                f"aws s3api put-public-access-block \\\n"
                                f"  --bucket {bucket} \\\n"
                                "  --public-access-block-configuration "
                                "BlockPublicAcls=true,IgnorePublicAcls=true,"
                                "BlockPublicPolicy=true,RestrictPublicBuckets=true\n\n"
                                "# Or in AWS Console:\n"
                                "# S3 → Bucket → Permissions → Block Public Access → Edit → Enable all"
                            ),
                        })
                        break

                elif res.status_code == 403:
                    # Bucket exists but is private — still flag it was found
                    findings.append({
                        "id": f"s3_bucket_found_{bucket[:20]}",
                        "title": f"AWS S3 Bucket Identified in Bundle: {bucket}",
                        "severity": "info",
                        "category": "Information Disclosure",
                        "technical_detail": (
                            f"S3 bucket '{bucket}' was found in the JS bundle and is currently private (HTTP 403). "
                            "The bucket name itself is exposed in your public JavaScript."
                        ),
                        "business_impact": (
                            "While the bucket is currently private, exposing the exact bucket name "
                            "helps attackers target it for misconfiguration attacks or enumerate its objects "
                            "if you ever accidentally change the ACL."
                        ),
                        "location": url,
                        "evidence": f"Bucket '{bucket}' found in JS bundle, HTTP 403 (private)",
                        "fix_available": False,
                        "fix_code": None,
                    })
                    break

            except Exception:
                continue

    return findings
