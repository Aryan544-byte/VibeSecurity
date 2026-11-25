from scanner.header_auditor import audit_headers


def test_flags_plain_http_and_wildcard_cors():
    ids = {f["id"] for f in audit_headers({"Access-Control-Allow-Origin": "*"}, "http://example.com")}
    assert {"no_https", "cors_wildcard"} <= ids
