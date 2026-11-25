"""Remove credentials from anything the learning engines are about to store."""

import re
from typing import Any

REDACTED = "[REDACTED]"

_TOKENS = re.compile(
    r"""(
        -----BEGIN[A-Z ]*PRIVATE\ KEY-----.*?(-----END[A-Z ]*PRIVATE\ KEY-----|\Z)
      | \b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{8,}
      | \bsk-[A-Za-z0-9_-]{16,}
      | \b(AKIA|ASIA)[A-Z0-9]{16}\b
      | \bgh[pousr]_[A-Za-z0-9]{20,}
      | \bgithub_pat_[A-Za-z0-9_]{20,}
      | \bre_[A-Za-z0-9]{6,}_[A-Za-z0-9]{10,}
      | \bgsk_[A-Za-z0-9]{20,}
      | \bAIza[A-Za-z0-9_-]{30,}
      | \bxox[abprs]-[A-Za-z0-9-]{10,}
      | \bsb_secret_[A-Za-z0-9_-]{10,}
      | \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}
    )""",
    re.VERBOSE | re.DOTALL,
)

# name = "value" / NAME=value where the name says it is a secret
_ASSIGNMENT = re.compile(
    r"""(?i)([\w.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[\w.-]*["']?\s*[:=]\s*)"""
    r"""(?:"[^"\n]*"|'[^'\n]*'|`[^`\n]*`|[A-Za-z0-9+/_\-]{8,}(?![\w.(\[]))"""
)

# scheme://user:password@host
_URL_PASSWORD = re.compile(r"([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+(@)", re.IGNORECASE)

_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "apikey", "x-api-key"}


def redact_text(text: str) -> str:
    text = _TOKENS.sub(REDACTED, text)
    text = _URL_PASSWORD.sub(rf"\1{REDACTED}\2", text)
    return _ASSIGNMENT.sub(rf'\1"{REDACTED}"', text)


def redact(value: Any) -> Any:
    """Redact strings inside nested dicts and lists."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            k: REDACTED if str(k).lower() in _SENSITIVE_HEADERS else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value
