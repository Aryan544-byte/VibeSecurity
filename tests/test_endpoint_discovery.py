from scanner.endpoint_discovery import discover_endpoints


def test_discovers_api_routes_and_tables():
    result = discover_endpoints("fetch('/api/users'); supabase.from('profiles').select()")
    assert "/api/users" in result["api_routes"]
    assert "profiles" in result["supabase_tables"]
