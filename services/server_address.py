"""The address honeypots use to reach this server.

The browser's address is not always reachable from a honeypot (for example when
the GUI is used through a proxy), so it can be set centrally or per honeypot.
"""

import ipaddress
import re
from urllib.parse import urlsplit

from config import Config
from database import get_db

DEFAULT_PORT = 8000  # published port in docker-compose.yml
_HOSTNAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9\-_.]{0,251}[A-Za-z0-9])?")


def normalize_server_url(value: str, browser_url: str) -> str:
    """Turn "10.0.0.5", "10.0.0.5:8000" or a full URL into a base URL.

    Without a scheme, http is used. Without a port, a bare host takes the
    browser's port when browsing over plain http, otherwise DEFAULT_PORT.
    The result ends up in a shell command, so anything else is rejected.

    Raises:
        ValueError: If the value is not a plain host, host:port or http(s) URL.
    """
    text = (value or "").strip().rstrip("/")
    if not text:
        return ""
    error = ValueError("Enter an IP address or URL such as 192.168.1.10 or http://192.168.1.10:8000")
    try:
        if ipaddress.ip_address(text).version == 6:
            text = f"[{text}]"
    except ValueError:
        pass
    has_scheme = "://" in text
    parts = urlsplit(text if has_scheme else f"http://{text}")
    host = parts.hostname or ""
    try:
        port = parts.port
        if ":" in host:
            if "%" in host:
                raise error
            host = f"[{ipaddress.IPv6Address(host)}]"
        elif not _HOSTNAME.fullmatch(host):
            raise error
    except ValueError:
        raise error from None
    if parts.scheme not in ("http", "https") or parts.path or parts.query or parts.fragment \
            or "@" in parts.netloc or port == 0:
        raise error
    if port is None and not has_scheme:
        browser = urlsplit(browser_url)
        port = browser.port if browser.scheme == "http" and browser.port else DEFAULT_PORT
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def is_localhost(host: str) -> bool:
    """Whether *host* (without port or brackets) names this machine."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_public_url(value: str) -> str:
    """Return a Public_URL as ``scheme://host[:port]``, or "" for a blank value.

    Raises:
        ValueError: If the value is not a plain http(s) address.
    """
    text = (value or "").strip()
    if not text:
        return ""
    error = ValueError("Enter an address such as https://blocker.example.com, without a path.")
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname or ""
        if ":" in host:
            if "%" in host:
                raise error
            host = f"[{ipaddress.IPv6Address(host)}]"
        elif not _HOSTNAME.fullmatch(host):
            raise error
    except ValueError:
        raise error from None
    if parts.scheme not in ("http", "https") or parts.path not in ("", "/") or "?" in text \
            or "#" in text or "@" in parts.netloc or port == 0:
        raise error
    if port == {"http": 80, "https": 443}[parts.scheme]:
        port = None
    return f"{parts.scheme}://{host}" + (f":{port}" if port else "")


def same_address(url: str, netloc: str) -> bool:
    """Whether *netloc* (a Host header) is the host and port of *url*."""
    parts = urlsplit(url)
    default = ":443" if parts.scheme == "https" else ":80"
    # A browser on plain HTTP leaves out port 80, a proxy may spell out 443
    ports = (default, ":80")
    def bare(text):
        text = text.lower()
        for port in ports:
            text = text.removesuffix(port)
        return text
    return bool(parts.netloc) and bare(parts.netloc) == bare(netloc)


def public_url(db_path: str = None) -> str:
    """The Public_URL that Users reach the Application at, or an empty string."""
    with get_db(db_path or Config.DATABASE_PATH) as conn:
        row = conn.execute("SELECT public_url FROM app_settings WHERE id = 1").fetchone()
    return (row["public_url"] or "") if row else ""


def configured_server_url() -> str:
    """The central setting, or an empty string."""
    with get_db(Config.DATABASE_PATH) as conn:
        row = conn.execute("SELECT honeypot_server_url FROM app_settings WHERE id = 1").fetchone()
    return (row["honeypot_server_url"] or "") if row else ""
