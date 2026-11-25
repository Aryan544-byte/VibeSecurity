from scanner.secret_scanner import scan_for_secrets


def test_finds_a_live_stripe_key():
    # Built at runtime so no key-like literal is committed
    key = "sk_" + "live_" + "a1B2c3D4" * 4
    assert scan_for_secrets(f'const stripe = "{key}";')


def test_clean_code_has_no_findings():
    assert scan_for_secrets("export const add = (a, b) => a + b;") == []
