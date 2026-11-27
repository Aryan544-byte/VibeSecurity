from scanner.header_auditor import audit_headers, check_script_integrity


def test_flags_plain_http_and_wildcard_cors():
    ids = {f["id"] for f in audit_headers({"Access-Control-Allow-Origin": "*"}, "http://example.com")}
    assert {"no_https", "cors_wildcard"} <= ids


def test_missing_x_frame_options_is_flagged_with_no_csp_at_all():
    ids = {f["id"] for f in audit_headers({}, "https://example.com")}
    assert "missing_x_frame" in ids


def test_csps_frame_ancestors_is_accepted_instead_of_x_frame_options():
    # A real, modern way to block framing; X-Frame-Options is not the only answer
    headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
    ids = {f["id"] for f in audit_headers(headers, "https://example.com")}
    assert "missing_x_frame" not in ids and "missing_frame_ancestors" not in ids


def test_csp_without_frame_ancestors_and_no_x_frame_options_is_still_flagged():
    # No protection against framing exists at all here, so both findings are warranted
    headers = {"Content-Security-Policy": "default-src 'self'"}
    ids = {f["id"] for f in audit_headers(headers, "https://example.com")}
    assert {"missing_frame_ancestors", "missing_x_frame"} <= ids


def test_a_real_x_frame_options_header_is_still_enough_on_its_own():
    headers = {"X-Frame-Options": "DENY"}
    ids = {f["id"] for f in audit_headers(headers, "https://example.com")}
    assert "missing_x_frame" not in ids


def test_a_cross_origin_script_with_no_integrity_is_flagged():
    html = '<html><head><script src="https://cdn.example.net/lib.js"></script></head></html>'
    [finding] = check_script_integrity(html, "https://app.example.com/")
    assert finding["id"] == "missing_sri_script" and "cdn.example.net" in finding["evidence"]


def test_same_origin_and_integrity_protected_scripts_are_not_flagged():
    html = (
        '<script src="/assets/app.js"></script>'
        '<script src="https://cdn.example.net/safe.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
    )
    assert check_script_integrity(html, "https://app.example.com/") == []


def test_no_html_means_no_findings():
    assert check_script_integrity("", "https://app.example.com/") == []


def test_cors_credentials_short_hsts_and_invalid_xcto():
    bad_headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Strict-Transport-Security": "max-age=600",
        "X-Content-Type-Options": "allow",
    }
    ids = {f["id"] for f in audit_headers(bad_headers, "https://example.com")}
    assert {"cors_wildcard", "cors_credentials_wildcard", "weak_hsts_max_age", "invalid_x_content_type_options"} <= ids

    good_headers = {
        "Access-Control-Allow-Origin": "https://app.example.com",
        "Access-Control-Allow-Credentials": "true",
        "Vary": "Origin",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Permissions-Policy": "camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
    }
    assert audit_headers(good_headers, "https://example.com") == []
