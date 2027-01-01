"""SSO connections, presets and the Public_URL (Requirements 3.1 to 3.8, 12.7)."""

import html

import pytest

from conftest import PASSWORD, login
from database import get_db
from services import server_address, vault
from services.sso import connections, presets

PUBLIC = "https://blocker.example.com"
TENANT = "11111111-2222-3333-4444-555555555555"
SECRET = "s3cret-client-value"


@pytest.fixture(autouse=True)
def clean(app):
    def wipe():
        with get_db() as conn:
            conn.execute("DELETE FROM sso_connections")
            conn.execute("UPDATE app_settings SET public_url = '' WHERE id = 1")
    wipe()
    yield
    wipe()


@pytest.fixture
def admin(client):
    csrf = login(client)

    def post(url, **data):
        return client.post(url, data={"csrf_token": csrf, **data}, follow_redirects=True)
    return post


def entra(**changes):
    return {"preset": "entra", "name": "Work", "tenant": TENANT, "client_id": "abc",
            "client_secret": SECRET, "scopes": "openid email profile",
            "group_claim": "groups", **changes}


def rows():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM sso_connections")]


def text(response):
    assert response.status_code == 200
    return html.unescape(response.get_data(as_text=True))


@pytest.mark.parametrize("preset, field, client_id, issuer", [
    ("entra", TENANT, "abc", f"https://login.microsoftonline.com/{TENANT}/v2.0"),
    ("cloudflare", "my-team", "abc123",
     "https://my-team.cloudflareaccess.com/cdn-cgi/access/sso/oidc/abc123"),
    ("generic", "https://id.example.com/", "abc", "https://id.example.com/"),
])
def test_presets_build_the_issuer_and_read_it_back(preset, field, client_id, issuer):
    assert presets.build_issuer(preset, field, client_id) == issuer
    assert presets.field_value(preset, issuer) == field


@pytest.mark.parametrize("preset, field", [
    ("entra", "common"), ("entra", "a/b"), ("cloudflare", "evil.com#"), ("cloudflare", ""),
])
def test_presets_refuse_values_that_would_change_the_address(preset, field):
    with pytest.raises(ValueError):
        presets.build_issuer(preset, field, "abc")


@pytest.mark.parametrize("issuer, accepted", [
    ("https://192.168.1.5/realm", True), ("http://localhost:9000", True),
    ("http://127.0.0.1/x", True), ("http://id.example.invalid", False),
    ("https://169.254.169.254/latest", False), ("https://0.0.0.0", False),
    ("https://user@id.example.invalid", False), ("https://id.example.invalid?x=1", False),
    ("ftp://localhost", False), ("https://", False),
])
def test_issuer_addresses(issuer, accepted):
    if accepted:
        connections.check_issuer(issuer)
    else:
        with pytest.raises(ValueError):
            connections.check_issuer(issuer)


@pytest.mark.parametrize("value, normalised", [
    ("HTTPS://Blocker.Example.com:443/", PUBLIC), ("http://localhost:8000", "http://localhost:8000"),
    ("https://[::1]:8443", "https://[::1]:8443"), ("", ""),
])
def test_public_url_is_normalised(value, normalised):
    assert server_address.normalize_public_url(value) == normalised


@pytest.mark.parametrize("value", [
    "blocker.example.com", "https://a.example.com/path", "https://u@a.example.com",
    "javascript://x", "https://a.example.com:99999", "https://a b", "https://a.example.com?",
])
def test_public_url_refuses_other_input(value):
    with pytest.raises(ValueError):
        server_address.normalize_public_url(value)


@pytest.mark.parametrize("url, allowed", [
    (PUBLIC, True), ("http://localhost:8000", True), ("http://127.0.0.1", True),
    ("http://[::1]:8000", True), ("http://blocker.example.com", False),
    ("http://localhost.example.com", False), ("", False),
])
def test_which_public_urls_allow_enabling(url, allowed):
    assert connections.public_url_allows_sso(url) is allowed


def test_add_edit_enable_disable_remove(admin, client):
    assert "Connection added" in text(admin("/settings/sso/connections", **entra()))
    [row] = rows()
    assert (row["enabled"], row["default_access"]) == (0, "none")
    assert SECRET not in row["secret_enc"]
    assert connections.client_secret(row["id"], None) == SECRET
    base = f"/settings/sso/connections/{row['id']}"

    refused = text(admin(f"{base}/enable"))
    assert "HTTPS or a localhost address" in refused
    admin("/settings/sso/public-url", public_url=PUBLIC)
    page = text(client.get(f"/settings/sso?edit={row['id']}"))
    assert f"{PUBLIC}/sso/{row['id']}/callback" in page
    assert f'value="{TENANT}"' in page
    assert SECRET not in page and row["secret_enc"] not in page

    assert "Connection enabled" in text(admin(f"{base}/enable"))
    # The Public URL cannot be weakened under an enabled connection
    for url in ("http://blocker.example.com", ""):
        assert "while a connection is enabled" in text(
            admin("/settings/sso/public-url", public_url=url))
    assert server_address.public_url() == PUBLIC

    admin(base, **entra(name="Renamed", client_secret=""))
    assert rows()[0]["name"] == "Renamed"
    assert connections.client_secret(row["id"], None) == SECRET

    admin(f"{base}/disable")
    assert rows()[0]["enabled"] == 0
    admin(f"{base}/remove")
    assert rows() == []
    assert admin(f"{base}/enable").status_code == 404


def test_a_new_issuer_needs_the_secret_again(admin):
    admin("/settings/sso/connections", **entra())
    row_id = rows()[0]["id"]
    page = text(admin(f"/settings/sso/connections/{row_id}",
                      **entra(tenant="other.example.com", client_secret="")))
    assert "because the issuer changes" in page
    assert TENANT in rows()[0]["issuer"]


def test_a_refused_form_keeps_the_input_but_not_the_secret(admin):
    page = text(admin("/settings/sso/connections", **entra(scopes="email")))
    assert "must include 'openid'" in page and f'value="{TENANT}"' in page
    assert SECRET not in page
    assert rows() == []


def test_an_unreadable_secret_is_marked_and_cannot_be_enabled(admin, client):
    admin("/settings/sso/public-url", public_url=PUBLIC)
    admin("/settings/sso/connections", **entra())
    [row] = rows()
    with get_db() as conn:
        conn.execute("UPDATE sso_connections SET secret_enc = ?",
                     (vault.encrypt(SECRET, "sso_connections", "secret_enc", row["id"] + 1),))
    assert "Re-enter secret" in text(client.get("/settings/sso"))
    assert "cannot be decrypted" in text(
        admin(f"/settings/sso/connections/{row['id']}/enable"))
    assert rows()[0]["enabled"] == 0


def test_operator_cannot_manage_connections(app, client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash) "
                     "SELECT 'sso-op', password_hash FROM users WHERE username = 'analyst'")
    try:
        headers = {"X-CSRF-Token": login(client, "sso-op", PASSWORD)}
        for url in ("/settings/sso/public-url", "/settings/sso/connections",
                    "/settings/sso/connections/1", "/settings/sso/connections/1/enable",
                    "/settings/sso/connections/1/remove"):
            assert client.post(url, headers=headers, data=entra()).status_code == 403
        assert rows() == []
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM users WHERE username = 'sso-op'")


def set_public_url(url):
    with get_db() as conn:
        conn.execute("UPDATE app_settings SET public_url = ? WHERE id = 1", (url,))


@pytest.mark.parametrize("base, secure", [
    ("http://blocker.example.com", True),      # behind a proxy that ends TLS
    ("http://192.168.1.10:8000", False),       # direct access keeps working
    ("http://blocker.example.com:8000", False),
])
def test_https_public_url_secures_only_requests_to_it(client, base, secure):
    set_public_url(PUBLIC)
    response = client.get("/login", base_url=base)
    assert ("; Secure" in response.headers["Set-Cookie"]) is secure
    assert ("Strict-Transport-Security" in response.headers) is secure


def test_saving_https_for_the_address_in_use_over_http_is_refused(client):
    csrf = login(client)
    response = client.post("/settings/sso/public-url", follow_redirects=True,
                           headers={"Origin": "http://localhost"},
                           data={"csrf_token": csrf, "public_url": "https://localhost"})
    assert "would stop sign-in" in text(response)
    assert server_address.public_url() == ""
