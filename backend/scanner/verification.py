"""
How much a website finding is backed by evidence. Nothing here runs code.

proven     the scanner obtained something it should not have, or made the site
           misbehave: a secret file, database rows, a redirect to another site
observed   a setting or string the scanner saw directly, without showing that
           it can be exploited: a missing header, a key in a script
suspected  everything else: patterns, version matches, AI suggestions
"""
from typing import Any, Dict, List

PROVEN, OBSERVED, SUSPECTED = "proven", "observed", "suspected"

_PROVEN_IDS = ("common_path_exposure", "git_directory_exposed", "source_map_exposure", "open_redirect",
               "graphql_introspection", "firebase_open_storage", "reflected_xss_confirmed",
               "cors_null_origin", "sqli_error_probe", "ssti_detected", "crlf_injection")
_PROVEN_PREFIXES = ("rls_disabled_", "path_traversal_confirmed_", "s3_open_bucket_", "ssrf_confirmed_")
_OBSERVED_IDS = ("no_https", "cors_wildcard", "cors_credentials_wildcard", "cors_credentials_missing_vary",
                 "missing_csp", "missing_x_frame", "missing_content_type_options",
                 "invalid_x_content_type_options", "weak_hsts_max_age",
                 "csp_quality_weak", "missing_referrer_policy", "unsafe_referrer_policy", "mixed_content",
                 "http_trace_enabled", "dangerous_http_methods_allowed", "cors_misconfig",
                 "missing_cache_control", "http_no_https_redirect", "host_header_injection",
                 "next_data_sensitive_leak", "insecure_http_form_action", "password_field_over_http",
                 "cert_expired", "cert_expiring_soon", "tls_cert_untrusted", "weak_tls_version",
                 "cookie_samesite_none_insecure", "cookie_invalid_host_prefix", "cookie_invalid_secure_prefix",
                 "tabnabbing_missing_noopener", "permissive_spf_record", "weak_dmarc_policy")
_OBSERVED_PREFIXES = ("missing_", "cookie_missing_flags_", "no_rate_limit_")
_RANK = {PROVEN: 0, OBSERVED: 1, SUSPECTED: 2}
_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def level(finding_id: str) -> str:
    if finding_id in _PROVEN_IDS or finding_id.startswith(_PROVEN_PREFIXES):
        return PROVEN
    if finding_id in _OBSERVED_IDS or finding_id.startswith(_OBSERVED_PREFIXES):
        return OBSERVED
    return SUSPECTED


def order(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Proven first, then by severity."""
    return sorted(findings, key=lambda f: (_RANK.get(f.get("verification"), 2), _SEVERITY.get(f.get("severity"), 4)))
