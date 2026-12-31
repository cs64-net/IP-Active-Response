"""Remove credentials from device error text before it is stored or logged."""

import json
import re
from urllib.parse import quote, quote_plus

MASK = "***"
MAX_LENGTH = 500

_SECRET_COLUMNS = ("web_password", "ssh_password", "enable_password",
                   "sudo_password", "ssh_key")
_SECRET_NAMES = ("password", "secret", "key", "token", "service_account_json")

_PATTERNS = (
    (re.compile(r"-----BEGIN [^-]*KEY-----.*?(-----END [^-]*KEY-----|$)", re.S), MASK),
    (re.compile(r"(://)[^/\s'\"]+@"), r"\1" + MASK + "@"),
    (re.compile(r"(?i)\b((?:password|passwd|secret|token|api_?key|key)=)[^&\s'\"]+"),
     r"\1" + MASK),
    (re.compile(r"(?i)\b(bearer )[\w.~+/=-]+"), r"\1" + MASK),
)


def _credential_values(value, secret):
    """Yield the secret strings in a stored credentials value."""
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    if isinstance(value, dict):
        for name, inner in value.items():
            yield from _credential_values(
                inner, any(word in name.lower() for word in _SECRET_NAMES))
    elif secret and isinstance(value, str):
        yield value


def redact(text, device: dict) -> str:
    """Return *text* without the credentials of *device*."""
    text = str(text)
    secrets = [device.get(column) for column in _SECRET_COLUMNS]
    secrets += _credential_values(device.get("cloud_credentials"), False)
    forms = set()
    for secret in secrets:
        # Very short values would mask ordinary words
        if isinstance(secret, str) and len(secret) >= 3:
            forms.update((secret, quote(secret, safe=""), quote_plus(secret),
                          repr(secret)[1:-1]))
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, MASK)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def reason(text, device: dict) -> str:
    """A redacted error message, short enough to store per IP."""
    return redact(text, device)[:MAX_LENGTH]
