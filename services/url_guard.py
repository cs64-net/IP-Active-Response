"""Outbound URL checks for server-side fetches (SSRF protection).

Private (RFC 1918) addresses are allowed on purpose because internal feed
servers are common. Loopback, link-local (cloud metadata), multicast and
unspecified addresses are refused.
"""

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

MAX_REDIRECTS = 5
MAX_BYTES = 50 * 1024 * 1024


def check_url(url: str) -> None:
    """Raise ValueError if *url* is not safe to fetch."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must be http or https with a hostname")
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return  # Unresolvable: the request itself will fail
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            raise ValueError(f"URL resolves to a disallowed address ({addr})")


def safe_get(url: str, headers=None, timeout: int = 30) -> requests.Response:
    """GET *url*, validating every redirect hop and capping the body size."""
    for _ in range(MAX_REDIRECTS + 1):
        check_url(url)
        response = requests.get(url, headers=headers, timeout=timeout,
                                allow_redirects=False, stream=True)
        if response.is_redirect:
            url = urljoin(url, response.headers["Location"])
            response.close()
            continue
        body = bytearray()
        for chunk in response.iter_content(65536):
            body.extend(chunk)
            if len(body) > MAX_BYTES:
                response.close()
                raise ValueError("Response is larger than 50 MB")
        response._content = bytes(body)
        return response
    raise ValueError("Too many redirects")
