"""Remove credentials from device error text before it is stored or logged."""

import json
import re
from urllib.parse import quote, quote_plus, urlsplit

from clients import vendors
from services import vault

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


def _plain(device: dict, column: str, db_path):
    """The value of *column* in clear; device rows hold it encrypted."""
    value = device.get(column)
    if isinstance(value, str) and value.startswith(vault.PREFIX):
        try:
            return vault.decrypt(value, "managed_devices", column, device.get("id"), db_path)
        except vault.DecryptError:
            return None  # no client was given it
    return value


def redact(text, device: dict, db_path=None) -> str:
    """Return *text* without the credentials of *device*."""
    text = str(text)
    secrets = [_plain(device, column, db_path) for column in _SECRET_COLUMNS]
    stored = _plain(device, "cloud_credentials", db_path)
    secrets += _credential_values(stored, False)
    if stored and vendors.get(device.get("device_type")):
        # A vendor module stores only secrets there, whatever their names
        try:
            secrets += json.loads(stored).values()
        except (ValueError, AttributeError):
            pass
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


def reason(text, device: dict, db_path=None) -> str:
    """A redacted error message, short enough to store per IP."""
    return redact(text, device, db_path)[:MAX_LENGTH]


# An absolute URL, without the punctuation that follows it in a sentence
_URL = re.compile(r"""(?i)\bhttps?://[^\s'"<>]+?(?=[:,.)]*(?:[\s'"<>]|$))""")
# urllib3 quotes the path and query alone: "... with url: /list?key=..."
_REQUEST_PATH = re.compile(r"(?i)(\burl: )\S+")


def url_origin(url: str) -> str:
    """Scheme, host and port of *url*, or '' if it cannot be read.

    A feed URL can carry a credential in its user info, path or query, so
    nothing else of it is shown outside the feed pages.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        host = f"[{host}]" if ":" in host else host
        return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")
    except ValueError:
        return ""


def feed_url(url: str) -> str:
    """*url* as it may be written to a log or the audit log."""
    return f"{url_origin(url)}/{MASK}"


_USER_INFO = re.compile(r"^([A-Za-z][\w+.-]*://)[^/?#]*@")
_SECRET_PARAMETER = re.compile(
    r"(?i)([?&;][^=&#;]*(?:key|token|secret|pass|pwd|auth|sig|cred)[^=&#;]*=)[^&#;]+")


def mask_url(url: str) -> str:
    """*url* as the feed pages show it: user info and secret query values masked.

    A token written as part of the path cannot be told apart and stays visible.
    """
    url = _USER_INFO.sub(r"\1" + MASK + "@", url or "")
    return _SECRET_PARAMETER.sub(r"\1" + MASK, url)


def feed_error(error, url: str) -> str:
    """The text of an *error* about the feed at *url*, without URL paths or queries."""
    text = str(error)
    if url:
        text = text.replace(url, feed_url(url))
    text = _URL.sub(lambda match: feed_url(match[0]), text)
    return _REQUEST_PATH.sub(r"\1" + MASK, text)
