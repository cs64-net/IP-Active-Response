"""Property 3: Public URL rule (Requirement 3.6).

Each example saves a series of Public_URLs and tries to enable an SSO_Connection,
in any order. An enabled connection must never coexist with a Public_URL that is
neither HTTPS nor a localhost address. Neither operation calls the provider.
"""
import ipaddress
from urllib.parse import urlsplit

from hypothesis import example, given, settings
from hypothesis import strategies as st

from database import get_db
from services import server_address
from services.sso import connections
from test_sso_signin import wipe

LOCAL = ("localhost", "LocalHost", "127.0.0.1", "127.8.9.10", "[::1]",
         "[0:0:0:0:0:0:0:1]")
REMOTE = ("blocker.example.com", "localhost.example.com", "127.0.0.1.example.com",
          "notlocalhost", "0.0.0.0", "192.168.1.10", "10.0.0.1", "[::]", "[2001:db8::1]",
          "localhost@example.com", "example.com#@localhost", "example.com\\@localhost",
          "127.1", "2130706433")

structured = st.tuples(
    st.sampled_from(["http", "https", "HTTP", "HTTPS", "ftp", ""]),
    st.sampled_from(LOCAL + REMOTE),
    st.sampled_from(["", ":80", ":443", ":8000", ":0", ":70000"]),
    st.sampled_from(["", "/", "/path", "?a=localhost", "#localhost"]),
).map(lambda p: f"{p[0]}://{p[1]}{p[2]}{p[3]}")
urls = st.one_of(structured, st.text(max_size=40),
                 st.text(max_size=20).map("http://".__add__))


def satisfies_the_rule(url: str) -> bool:
    """Requirement 3.6, stated apart from the code under test."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "https":
        return bool(host)
    if parts.scheme != "http":
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def state(connection_id):
    return (bool(connections.find_connection(connection_id, None)["enabled"]),
            server_address.public_url())


@settings(max_examples=100, deadline=None)
@given(st.lists(st.one_of(urls, st.just("enable"), st.just("disable")), max_size=8))
@example(["http://192.168.1.10", "enable"])
@example(["http://localhost:8000", "enable", "http://blocker.example.com", ""])
@example(["https://blocker.example.com", "enable", "http://127.0.0.1", "ftp://localhost"])
def test_property_3_public_url_rule(app, steps):
    """**Validates: Requirements 3.6**"""
    wipe()
    connection_id = connections.add_connection("generic", {
        "name": "Work", "issuer": "https://192.0.2.1", "client_id": "c",
        "client_secret": "s", "scopes": "openid", "group_claim": "groups"}, None)
    try:
        for step in steps:
            enabled, before = state(connection_id)
            try:
                if step in ("enable", "disable"):
                    connections.set_enabled(connection_id, step == "enable", None)
                else:
                    connections.save_public_url(
                        server_address.normalize_public_url(step), None)
            except ValueError:
                assert state(connection_id) == (enabled, before)
                if step == "enable":
                    assert not satisfies_the_rule(before)
            else:
                if step == "enable":
                    assert satisfies_the_rule(before)
            enabled, url = state(connection_id)
            assert not enabled or satisfies_the_rule(url), (step, url)
    finally:
        wipe()
    with get_db() as conn:
        assert not conn.execute("SELECT 1 FROM sso_connections").fetchone()
