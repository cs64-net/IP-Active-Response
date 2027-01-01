"""Vendored front-end assets (Requirement 26.12, 26.13).

**Validates: Requirements 26.12, 26.13**

Every page is rendered and each URL the browser would load is checked: it must
stay on the application, and a ``static/`` URL must name an existing file, as
must each ``url()`` inside a referenced stylesheet (the icon fonts).
"""

import posixpath
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from conftest import login
from database import get_db
from engine_fakes import add_device

ROOT = Path(__file__).resolve().parent.parent
PAGES = ["/dashboard", "/devices", "/dns-blocks", "/feeds", "/honeypot", "/operations", "/about",
         "/settings/general", "/settings/engine", "/settings/security", "/settings/users",
         "/settings/sso", "/settings/honeypot", "/settings/api", "/settings/api/docs", "/settings/account"]
CSS_URL = re.compile(r"""url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"\s]*))\s*\)|@import\s+["']([^"']*)["']""")


class _Assets(HTMLParser):
    """Collects the URLs a page loads. Links a user follows are not loads."""

    def __init__(self):
        super().__init__()
        self.urls, self._in_style = [], False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self._in_style = tag == "style"
        names = {"link": ["href"], "object": ["data"], "video": ["src", "poster"]}.get(tag, ["src"])
        self.urls += [attrs[n] for n in names if attrs.get(n)]
        self.urls += [part.split()[0] for part in (attrs.get("srcset") or "").split(",") if part.strip()]
        self.urls += _css_urls(attrs.get("style") or "")

    def handle_endtag(self, tag):
        self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.urls += _css_urls(data)


def _css_urls(css):
    return [next(filter(None, groups), "") for groups in CSS_URL.findall(css)]


def _check(url, base="/"):
    """Assert that ``url`` is served by the application and exists if static."""
    parts = urlsplit(url)
    if parts.scheme == "data" or url.startswith("#"):
        return
    assert not parts.scheme and not parts.netloc, f"loads from another host: {url}"
    path = posixpath.normpath(posixpath.join(base, parts.path))
    assert path.startswith("/static/"), f"not a static file: {url}"
    file = ROOT / path.lstrip("/")
    assert file.is_file(), f"missing file: {path}"
    if file.suffix == ".css":
        for inner in _css_urls(file.read_text(encoding="utf-8")):
            _check(inner, posixpath.dirname(path) + "/")


def _page_urls(response):
    assert response.status_code == 200, f"{response.request.path} -> {response.location}"
    parser = _Assets()
    parser.feed(response.get_data(as_text=True))
    return parser.urls


def test_no_page_loads_from_another_host_and_static_files_exist(client):
    urls = _page_urls(client.get("/login"))
    login(client)
    device_id = add_device(None)  # the dashboard redirects while there is none
    try:
        for page in PAGES:
            urls += _page_urls(client.get(page))
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))

    for url in set(urls):
        _check(url)

    loaded = {urlsplit(url).path for url in urls}
    assert {
        "/static/vendor/bootstrap-5.3.3/bootstrap.min.css",
        "/static/vendor/bootstrap-5.3.3/bootstrap.bundle.min.js",
        "/static/vendor/bootstrap-icons-1.11.3/bootstrap-icons.min.css",
        "/static/app.css",
        "/static/app.js",
    } <= loaded
