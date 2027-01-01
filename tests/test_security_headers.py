"""Content Security Policy, nonces, secure cookies and HSTS (Requirements 12.6, 12.7)."""

import re
from html.parser import HTMLParser
from pathlib import Path

from conftest import PASSWORD, login

from auth import hash_password
from database import get_db

ROOT = Path(__file__).resolve().parent.parent
PAGES = {"/login", "/dashboard", "/operations", "/devices", "/feeds", "/honeypot",
         "/dns-blocks", "/about",
         "/settings/account"}
# An event handler written as markup, also inside a string built by a script.
# `node.onclick = fn` is a property, which the policy allows.
HANDLER = re.compile(r"""[\s"'`/]on[a-z]{3,}\s*=\s*\\?["']""", re.IGNORECASE)


class Markup(HTMLParser):
    def __init__(self, nonce):
        super().__init__()
        self.nonce, self.problems = nonce, []

    def handle_starttag(self, tag, attrs):
        found = dict(attrs)
        for name, value in attrs:
            if name.startswith("on"):
                self.problems.append(f"<{tag} {name}>")
            if (value or "").strip().lower().startswith("javascript:"):
                self.problems.append(f"<{tag} {name}=javascript:>")
        if tag == "script" and "src" in found:
            if not re.match(r"/(?!/)", found["src"]):
                self.problems.append(f"script from {found['src']}")
        elif tag in ("script", "style") and found.get("nonce") != self.nonce:
            self.problems.append(f"<{tag}> without the nonce")


def check(response, where):
    """Check the headers of *response* and, for HTML, its markup. Return the nonce."""
    policy = response.headers.get("Content-Security-Policy", "")
    directives = dict(part.split(" ", 1) for part in policy.split("; ") if " " in part)
    nonce = re.search(r"'nonce-([^']+)'", directives.get("script-src", ""))
    assert nonce, (where, policy)
    assert directives["default-src"] == "'self'", where
    assert directives["script-src"] == f"'self' 'nonce-{nonce[1]}'", where
    assert directives["style-src"] == f"'self' 'nonce-{nonce[1]}'", where
    assert directives["frame-ancestors"] == "'none'", where
    assert directives["object-src"] == "'none'", where
    assert response.headers["X-Content-Type-Options"] == "nosniff", where
    assert response.headers["X-Frame-Options"] == "DENY", where
    assert response.headers["Referrer-Policy"] == "same-origin", where
    if response.mimetype == "text/html":
        markup = Markup(nonce[1])
        markup.feed(response.get_data(as_text=True))
        assert not markup.problems, (where, markup.problems)
    return nonce[1]


def test_every_page_has_the_headers_and_no_inline_code(app, client):
    check(client.get("/login"), "/login")
    login(client)
    seen = {"/login"}
    # The dashboard redirects to Devices while there is no device
    with get_db(app.config["DATABASE_PATH"]) as conn:
        device_id = conn.execute("INSERT INTO managed_devices (hostname, device_type)"
                                 " VALUES ('csp-page.invalid', 'linux')").lastrowid
    try:
        for rule in app.url_map.iter_rules():
            if ("GET" not in rule.methods or rule.arguments
                    or rule.endpoint in ("static", "auth.logout")):
                continue
            response = client.get(rule.rule)
            check(response, rule.rule)
            if response.status_code == 200 and response.mimetype == "text/html":
                seen.add(rule.rule)
    finally:
        with get_db(app.config["DATABASE_PATH"]) as conn:
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device_id,))
    for name in ("general", "engine", "security", "users", "sso", "honeypot", "api"):
        check(client.get(f"/settings/{name}"), name)
    assert PAGES <= seen, PAGES - seen
    check(client.get("/static/app.js"), "static")
    check(client.get("/no-such-page"), "404")


def test_welcome_and_password_dialogs(app, client):
    login(client)
    with client.session_transaction() as sess:
        sess["show_welcome"] = True
    response = client.get("/devices")
    assert b'id="welcomeModal"' in response.data
    check(response, "welcome")

    with get_db(app.config["DATABASE_PATH"]) as conn:
        conn.execute("INSERT OR REPLACE INTO users (username, password_hash, must_change_password, role)"
                     " VALUES ('newcomer', ?, 1, 'admin')", (hash_password(PASSWORD),))
    try:
        fresh = app.test_client()
        login(fresh, "newcomer")
        response = fresh.get("/devices")
        assert b'id="forcePasswordModal"' in response.data
        check(response, "forced password change")
    finally:
        with get_db(app.config["DATABASE_PATH"]) as conn:
            conn.execute("DELETE FROM users WHERE username = 'newcomer'")


def test_sources_hold_no_inline_handlers_or_unnonced_blocks():
    """Covers markup that only appears with data or is built by a script."""
    sources = [*(p for p in (ROOT / "templates").rglob("*") if p.is_file()), ROOT / "static" / "app.js"]
    for path in sources:
        text = path.read_text(encoding="utf-8")
        assert not HANDLER.search(text), (path.name, HANDLER.search(text)[0])
        assert "javascript:" not in text.lower(), path.name
        for tag in re.findall(r"<(?:script|style)\b(?![^>]*\bsrc=)(?:\{\{.*?\}\}|[^>])*>", text):
            assert 'nonce="{{ csp_nonce() }}"' in tag, (path.name, tag)


def test_each_response_has_its_own_nonce(client):
    first = check(client.get("/login"), "first")
    assert first != check(client.get("/login"), "second")


def _sign_in(client, scheme):
    base = f"{scheme}://localhost"
    client.get("/login", base_url=base)
    with client.session_transaction(base_url=base) as sess:
        csrf = sess["_csrf"]
    return client.post("/login", base_url=base, data={
        "username": "analyst", "password": PASSWORD, "csrf_token": csrf})


def test_plain_http_has_no_secure_cookie_or_hsts(client):
    response = _sign_in(client, "http")
    assert "Secure" not in response.headers["Set-Cookie"]
    assert "Strict-Transport-Security" not in response.headers


def test_https_request_gets_secure_cookie_and_hsts(client):
    response = _sign_in(client, "https")
    assert "; Secure" in response.headers["Set-Cookie"]
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_configured_https_applies_behind_a_tls_proxy(app, client, monkeypatch):
    monkeypatch.setitem(app.config, "SESSION_COOKIE_SECURE", True)
    response = client.get("/login")
    assert "; Secure" in response.headers["Set-Cookie"]
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
