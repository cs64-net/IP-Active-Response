"""OIDC sign-in and SSO session rules (Requirements 4.1 to 4.8)."""

import base64
import hashlib
import hmac
import html
import json
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from joserfc import jwt
from joserfc.jwk import OctKey, RSAKey

from conftest import PASSWORD, login, token
from database import get_db
from oidc_fake import CLIENT_ID, CLIENT_SECRET, Provider
from routes import sso_routes
from services import clock
from services.sso import connections, oidc

PUBLIC = "http://localhost"


@pytest.fixture(scope="module")
def server():
    provider = Provider()
    yield provider
    provider.close()


@pytest.fixture
def provider(server):
    server.claims.clear()
    server.metadata.clear()
    server.forge = None
    server.refusal = None
    return server


def wipe():
    """Remove every connection, its accounts and requests, and the Public_URL."""
    with get_db() as conn:
        conn.execute("DELETE FROM sso_connections")
        conn.execute("UPDATE app_settings SET public_url = '' WHERE id = 1")
    sso_routes._flow_limiter._attempts.clear()


@pytest.fixture(autouse=True)
def clean(app):
    wipe()
    yield
    wipe()


def connect(provider, default_access="soc_operator", name="Work", **form):
    path = None  # the default database, which the routes use
    connections.save_public_url(PUBLIC, path)
    connection_id = connections.add_connection("generic", {
        "name": name, "issuer": provider.issuer, "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET, "scopes": "openid email profile",
        "group_claim": "groups", "default_access": default_access, **form}, path)
    connections.set_enabled(connection_id, True, path)
    return connection_id


def begin(client, provider, connection_id, subject="subject-1"):
    """Start a sign-in and return the callback path the provider would send."""
    response = client.get(f"/sso/{connection_id}/start")
    assert response.location.startswith(f"{provider.issuer}/authorize?")
    code, state = provider.authorize(response.location, subject)
    return f"/sso/{connection_id}/callback?code={code}&state={state}"


def sso_login(client, provider, connection_id, subject="subject-1"):
    response = client.get(begin(client, provider, connection_id, subject))
    assert response.location == "/dashboard", refusals()[-1:]
    with client.session_transaction() as sess:
        return dict(sess)


def signed_in(client):
    return client.get("/settings/account").status_code == 200


def refusals():
    with get_db() as conn:
        return [r["details"] for r in conn.execute(
            "SELECT details FROM audit_log WHERE action = 'SSO sign-in refused' ORDER BY id")]


def sso_accounts():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM sso_users ORDER BY id")]


def local_accounts():
    with get_db() as conn:
        return [tuple(r) for r in conn.execute("SELECT * FROM users ORDER BY id")]


def test_login_page_offers_enabled_connections_and_the_local_form(client, provider):
    assert "sso-buttons" not in client.get("/login").get_data(as_text=True)
    shown = connect(provider, name="Work")
    hidden = connect(provider, name="Old")
    connections.set_enabled(hidden, False, None)
    page = client.get("/login").get_data(as_text=True)
    assert f'href="/sso/{shown}/start"' in page and "Sign in with Work" in page
    assert f"/sso/{hidden}/start" not in page
    assert 'name="password"' in page


def test_sign_in_creates_a_separate_account(client, provider):
    provider.claims.update(name="analyst", email="analyst@example.invalid")
    before = local_accounts()
    connection_id = connect(provider)
    session = sso_login(client, provider, connection_id)
    assert (session["auth"], session["user"]) == ("sso", "analyst (SSO)")
    assert signed_in(client)
    assert client.get("/devices").status_code == 403  # the SOC_Operator Role applies
    sso_login(client.application.test_client(), provider, connection_id)
    assert [(a["subject"], a["role"]) for a in sso_accounts()] == [("subject-1", "soc_operator")]
    assert local_accounts() == before


def test_the_same_subject_of_two_connections_is_two_accounts(client, provider):
    for name in ("One", "Two"):
        sso_login(client, provider, connect(provider, name=name))
    assert len(sso_accounts()) == 2


def test_no_default_access_refuses_and_says_so(client, provider):
    connection_id = connect(provider, default_access="none")
    page = client.get(begin(client, provider, connection_id), follow_redirects=True)
    assert "has no access" in html.unescape(page.get_data(as_text=True))
    assert not signed_in(client) and not sso_accounts() and refusals()


def test_a_response_works_once_and_only_in_its_browser(app, client, provider):
    connection_id = connect(provider)
    callback = begin(client, provider, connection_id)
    other = app.test_client()
    other.get(f"/sso/{connection_id}/start")
    assert other.get(callback).location == "/login"
    assert client.get(callback).location == "/login"  # used up by the attempt above
    assert not signed_in(client)

    callback = begin(client, provider, connection_id)
    assert client.get(callback).location == "/dashboard"
    client.get("/logout")
    assert client.get(callback).location == "/login"
    assert "already used" in refusals()[-1]


def test_an_old_request_and_another_connection_are_refused(client, provider, monkeypatch):
    first, second = connect(provider, name="One"), connect(provider, name="Two")
    callback = begin(client, provider, first)
    assert client.get(callback.replace(f"/sso/{first}/", f"/sso/{second}/")).location == "/login"
    assert "another connection" in refusals()[-1]

    callback = begin(client, provider, first)
    later = clock.now() + timedelta(minutes=10)
    monkeypatch.setattr(clock, "now", lambda: later)
    assert client.get(callback).location == "/login"
    assert "expired" in refusals()[-1]


@pytest.mark.parametrize("claims", [
    {"iss": "https://other.example.invalid"}, {"aud": "someone-else"}, {"nonce": "wrong"},
    {"nonce": None}, {"exp": 1}, {"exp": None}, {"sub": None},
    {"aud": [CLIENT_ID, "other"]}, {"azp": "other"},
])
def test_wrong_claims_are_refused(client, provider, claims):
    connection_id = connect(provider)
    provider.claims.update(claims)
    assert client.get(begin(client, provider, connection_id)).location == "/login"
    assert not signed_in(client) and not sso_accounts() and refusals()


def test_only_the_providers_asymmetric_keys_are_accepted(provider):
    jwks = {"keys": [provider.key.as_dict(private=False)]}

    def verify(id_token, keys=jwks):
        return oidc.verify_id_token(id_token, keys, provider.issuer, CLIENT_ID, "n")

    assert verify(provider.id_token("s", "n"))["sub"] == "s"
    secret = OctKey.import_key("k" * 40, {"kid": "k1"})
    forged = [
        provider.id_token("s", "n", key=RSAKey.generate_key(2048, parameters={"kid": "k1"})),
        provider.id_token("s", "n", key=secret, header={"alg": "HS256", "kid": "k1"}),
        "eyJhbGciOiJub25lIn0." + provider.id_token("s", "n").split(".")[1] + ".",
    ]
    for id_token in forged:
        with pytest.raises(Exception):
            verify(id_token, {"keys": jwks["keys"] + [secret.as_dict()]})


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def with_header(header: dict, id_token: str, sign=None) -> str:
    """The claims of *id_token* under another header, signed by *sign* or not at all."""
    signed = f"{b64(json.dumps(header).encode())}.{id_token.split('.')[1]}"
    return f"{signed}.{b64(sign(signed.encode())) if sign else ''}"


def hs256(key: bytes):
    return lambda id_token: with_header(
        {"alg": "HS256", "kid": "k1"}, id_token,
        lambda signed: hmac.new(key, signed, hashlib.sha256).digest())


def other_subject(id_token: str) -> str:
    """The provider's signature over changed claims."""
    header, payload, signature = id_token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    return f"{header}.{b64(json.dumps({**claims, 'sub': 'admin'}).encode())}.{signature}"


def other_key(id_token: str) -> str:
    claims = json.loads(base64.urlsafe_b64decode(id_token.split(".")[1] + "=="))
    key = RSAKey.generate_key(2048, parameters={"kid": "k1"})
    return jwt.encode({"alg": "RS256", "kid": "k1"}, claims, key)


FORGERIES = {
    "another key": lambda provider: other_key,
    "changed claims": lambda provider: other_subject,
    "no signature": lambda provider: lambda t: t.rsplit(".", 1)[0] + ".",
    "alg none": lambda provider: lambda t: with_header({"alg": "none"}, t),
    # Algorithm confusion: the public key or the client secret as an HMAC key
    "HS256 public PEM": lambda provider: hs256(provider.key.as_pem(private=False)),
    "HS256 public JWK": lambda provider: hs256(
        json.dumps(provider.key.as_dict(private=False)).encode()),
    "HS256 client secret": lambda provider: hs256(CLIENT_SECRET.encode()),
    "not a token": lambda provider: lambda t: "not-a-token",
}


@pytest.mark.parametrize("forgery", FORGERIES)
def test_a_forged_id_token_is_refused_by_the_callback(client, provider, forgery):
    connection_id = connect(provider)
    provider.forge = FORGERIES[forgery](provider)
    assert client.get(begin(client, provider, connection_id)).location == "/login"
    assert not signed_in(client) and not sso_accounts()
    # Refused for the token itself, not because the exchange broke down
    reason = json.loads(refusals()[-1])["reason"]
    assert reason.endswith("Error") and "Connection" not in reason, reason


@pytest.mark.parametrize("claim", ["iat", "nbf"])
def test_a_token_from_the_future_is_refused(client, provider, claim):
    connection_id = connect(provider)
    provider.claims[claim] = int(clock.now().timestamp()) + 600
    assert client.get(begin(client, provider, connection_id)).location == "/login"
    assert not signed_in(client) and not sso_accounts()


@pytest.mark.parametrize("name", ["authorization_endpoint", "token_endpoint", "jwks_uri"])
@pytest.mark.parametrize("address", [
    "https://169.254.169.254/x", "http://id.example.invalid/x", "file:///etc/passwd",
    "https://user@id.example.invalid/x", None,
])
def test_discovered_addresses_are_checked(client, provider, name, address):
    connection_id = connect(provider)
    provider.metadata[name] = address
    assert client.get(f"/sso/{connection_id}/start").location == "/login"


def test_a_remote_issuer_cannot_name_an_address_on_this_machine():
    for url in ("http://127.0.0.1:5000/x", "https://localhost/x"):
        with pytest.raises(ValueError):
            connections.check_endpoint(url, "https://id.example.invalid")
    connections.check_endpoint("https://192.0.2.1/auth?p=1", "https://192.0.2.1")


def test_start_moves_to_the_public_url_first(client, provider):
    connection_id = connect(provider)
    response = client.get(f"/sso/{connection_id}/start", base_url="http://192.0.2.10")
    assert response.location == f"{PUBLIC}/sso/{connection_id}/start?via=public"
    response = client.get(f"/sso/{connection_id}/start?via=public", base_url="http://192.0.2.10")
    assert response.location.startswith(provider.issuer)
    query = parse_qs(urlsplit(response.location).query)
    assert query["redirect_uri"] == [f"{PUBLIC}/sso/{connection_id}/callback"]


def test_a_disabled_connection_starts_nothing(client, provider):
    connection_id = connect(provider)
    callback = begin(client, provider, connection_id)
    connections.set_enabled(connection_id, False, None)
    assert client.get(f"/sso/{connection_id}/start").location == "/login"
    connections.set_enabled(connection_id, True, None)
    assert client.get(callback).location == "/login"


@pytest.mark.parametrize("end", ["disable", "remove"])
def test_disabling_or_removing_the_connection_ends_the_session(client, provider, end):
    connection_id = connect(provider)
    sso_login(client, provider, connection_id)
    with client.session_transaction() as sess:
        kept = dict(sess)
    if end == "disable":
        connections.set_enabled(connection_id, False, None)
        connections.set_enabled(connection_id, True, None)  # does not revive it
    else:
        connections.remove_connection(connection_id, None)
    with client.session_transaction() as sess:
        sess.update(kept)
    assert not signed_in(client)


def test_an_sso_session_ends_after_8_hours_despite_activity(client, provider, monkeypatch):
    sso_login(client, provider, connect(provider))
    start = clock.now()
    monkeypatch.setattr(clock, "now", lambda: start + timedelta(hours=7, minutes=59))
    assert signed_in(client)
    monkeypatch.setattr(clock, "now", lambda: start + timedelta(hours=8, seconds=1))
    assert not signed_in(client)


def test_sso_sessions_have_no_password_and_need_a_csrf_token(client, provider):
    provider.claims.update(name="analyst")
    sso_login(client, provider, connect(provider, default_access="admin"))
    assert "managed by your identity service" in client.get("/settings/account").get_data(as_text=True)
    body = {"current_password": PASSWORD, "new_password": "another-long-password"}
    assert client.post("/users/change-password", json=body).status_code == 400  # no CSRF token
    with client.session_transaction() as sess:
        headers = {"X-CSRF-Token": sess["_csrf"]}
    before = local_accounts()
    response = client.post("/users/change-password", json=body, headers=headers)
    assert response.status_code == 400 and "identity service" in response.json["message"]
    assert local_accounts() == before


def test_sso_admins_do_not_count_as_local_admins(client, provider):
    provider.claims.update(name="analyst")  # same name as the local account
    sso_login(client, provider, connect(provider, default_access="admin"))
    client.get("/settings/account")  # renders the CSRF token
    with client.session_transaction() as sess:
        headers = {"X-CSRF-Token": sess["_csrf"]}
    with get_db() as conn:
        others = [(r["id"],) for r in conn.execute(
            "SELECT id FROM users WHERE role = 'admin' AND username != 'analyst'")]
        conn.executemany("UPDATE users SET role = 'soc_operator' WHERE id = ?", others)
    try:
        before = local_accounts()
        response = client.post("/users/remove", json={"username": "analyst"}, headers=headers)
        assert "Admin role" in response.json["message"] and local_accounts() == before
    finally:
        with get_db() as conn:
            conn.executemany("UPDATE users SET role = 'admin' WHERE id = ?", others)


def test_an_sso_sign_in_replaces_a_session_that_must_change_its_password(client, provider):
    connection_id = connect(provider)
    with get_db() as conn:
        conn.execute("UPDATE users SET must_change_password = 1 WHERE username = 'analyst'")
    try:
        login(client)
        session = sso_login(client, provider, connection_id)
        assert "pwf" not in session and signed_in(client)
    finally:
        with get_db() as conn:
            conn.execute("UPDATE users SET must_change_password = 0 WHERE username = 'analyst'")


def test_local_sign_in_keeps_working_while_the_provider_is_down(client, provider):
    connect(provider)
    with get_db() as conn:
        conn.execute("UPDATE sso_connections SET issuer = 'http://127.0.0.1:9'")
    client.post("/login", data={"username": "analyst", "password": PASSWORD,
                                "csrf_token": token(client)})
    assert signed_in(client)

def save(connection_id, provider, **changes):
    return connections.update_connection(connection_id, {
        "name": "Work", "issuer": provider.issuer, "client_id": CLIENT_ID,
        "scopes": "openid email profile", "group_claim": "groups",
        "default_access": "soc_operator", **changes}, None)


MAPPED = {"admin_groups": "net-admins\r\n", "operator_groups": " SOC Analysts \n\nhelpdesk"}


@pytest.mark.parametrize("groups, role", [
    (["helpdesk", "net-admins"], "admin"), (["SOC Analysts"], "soc_operator"),
    ("helpdesk", "soc_operator"), (["NET-ADMINS"], None), ([], None), (None, None),
])
def test_group_mappings_decide_the_role(client, provider, groups, role):
    connection_id = connect(provider, default_access="admin", **MAPPED)
    provider.claims.update(groups=groups)
    response = client.get(begin(client, provider, connection_id))
    assert response.location == ("/dashboard" if role else "/login")
    assert [a["role"] for a in sso_accounts()] == ([role] if role else [])


def test_the_named_claim_is_read_and_the_role_follows_the_response(app, client, provider):
    connection_id = connect(provider, group_claim="roles", **MAPPED)
    provider.claims.update(roles=["net-admins"], groups=["helpdesk"])
    sso_login(client, provider, connection_id)
    assert client.get("/devices").status_code == 200
    provider.claims.update(roles=["helpdesk"])
    sso_login(app.test_client(), provider, connection_id)
    assert client.get("/devices").status_code == 403  # the older session follows
    provider.claims.update(roles=[])
    other = app.test_client()
    page = other.get(begin(other, provider, connection_id), follow_redirects=True)
    assert "has no access" in html.unescape(page.get_data(as_text=True))
    assert not sso_accounts() and not signed_in(client)


@pytest.mark.parametrize("changes, ends", [
    ({**MAPPED, "name": "Renamed"}, False),
    ({**MAPPED, "default_access": "none"}, False),  # unused while groups are mapped
    ({"admin_groups": "net-admins"}, True),
    ({**MAPPED, "group_claim": "roles"}, True),
    ({}, True),
])
def test_changing_the_access_rules_ends_sessions(client, provider, changes, ends):
    connection_id = connect(provider, **MAPPED)
    provider.claims.update(groups=["helpdesk"])
    sso_login(client, provider, connection_id)
    assert save(connection_id, provider, **changes) is ends
    assert signed_in(client) is not ends


def test_invalid_mappings_are_refused(provider):
    connection_id = connect(provider, **MAPPED)
    stored = connections.mappings(connection_id, None)
    assert stored == {"net-admins": "admin", "SOC Analysts": "soc_operator",
                      "helpdesk": "soc_operator"}
    for changes in ({"admin_groups": "a", "operator_groups": "a"},
                    {"admin_groups": "x" * 257}, {"default_access": "root"}):
        with pytest.raises(ValueError):
            save(connection_id, provider, **changes)
    assert connections.mappings(connection_id, None) == stored


def run_test(client, connection_id, origin=PUBLIC):
    return client.post(f"/sso/{connection_id}/test",
                       headers={"X-CSRF-Token": token(client), "Origin": origin})


def test_an_admin_tests_a_disabled_connection_without_signing_anyone_in(client, provider):
    connection_id = connect(provider, **MAPPED)
    connections.set_enabled(connection_id, False, None)
    provider.claims.update(groups=["net-admins", "<b>x</b>"])
    login(client)
    with client.session_transaction() as sess:
        before = dict(sess)
    url = run_test(client, connection_id).json["url"]
    code, state = provider.authorize(url)
    callback = f"/sso/{connection_id}/callback?code={code}&state={state}"
    page = client.get(callback).get_data(as_text=True)
    assert "subject-1" in page and "sam@example.invalid" in page and "net-admins" in page
    assert "<strong>Admin</strong>" in page and "<b>x</b>" not in page
    assert not sso_accounts()
    with client.session_transaction() as sess:
        assert (sess["auth"], sess["uid"]) == (before["auth"], before["uid"])
    assert client.get(callback).location == "/login"  # single use


def test_a_test_sign_in_needs_an_admin_session_and_the_public_url(app, client, provider):
    connection_id = connect(provider)
    assert run_test(client, connection_id).status_code in (302, 401, 403)
    login(client)
    response = run_test(client, connection_id, origin="http://192.0.2.10")
    assert response.status_code == 400 and PUBLIC in response.json["message"]
    # The Admin signs out before the provider answers
    code, state = provider.authorize(run_test(client, connection_id).json["url"])
    with client.session_transaction() as sess:
        browser = sess["sso_browser"]
        sess.clear()
        sess["sso_browser"] = browser
    response = client.get(f"/sso/{connection_id}/callback?code={code}&state={state}")
    assert response.location == "/login" and "Admin session" in refusals()[-1]
    assert not signed_in(client) and not sso_accounts()


def test_a_failed_test_shows_the_admin_the_reason(client, provider):
    connection_id = connect(provider)
    login(client)
    provider.claims.update(aud="someone-else")
    code, state = provider.authorize(run_test(client, connection_id).json["url"])
    page = client.get(f"/sso/{connection_id}/callback?code={code}&state={state}",
                      follow_redirects=True).get_data(as_text=True)
    assert "The test sign-in failed" in page


# --- Optional groups and provider errors -------------------------------------

def requested_scopes(client, connection_id):
    location = client.get(f"/sso/{connection_id}/start").location
    return parse_qs(urlsplit(location).query)["scope"][0].split()


@pytest.mark.parametrize("scopes, preset, mapped, expected", [
    ("openid email profile groups", "cloudflare", False, "openid email profile"),
    ("openid email profile", "cloudflare", True, "openid email profile groups"),
    ("openid email profile groups", "cloudflare", True, "openid email profile groups"),
    ("openid email", "entra", True, "openid email"),
    ("openid groups email", "generic", False, "openid email"),
    ("openid groups email", "generic", True, "openid email groups"),
])
def test_groups_are_requested_only_for_mappings(scopes, preset, mapped, expected):
    assert oidc.request_scopes(scopes, preset, mapped) == expected


def test_without_mappings_the_groups_scope_and_claim_are_not_needed(client, provider):
    connection_id = connect(provider, default_access="soc_operator",
                            scopes="openid email profile groups", group_claim="")
    assert requested_scopes(client, connection_id) == ["openid", "email", "profile"]
    sso_login(client, provider, connection_id)
    assert signed_in(client) and sso_accounts()[0]["role"] == "soc_operator"


def test_with_mappings_the_stored_groups_scope_is_requested(client, provider):
    connection_id = connect(provider, scopes="openid groups", admin_groups="net-admins")
    assert requested_scopes(client, connection_id) == ["openid", "groups"]


NOT_OIDC = (404, {"error": "invalid_client",
                  "error_description": "Application is not an OIDC application"})


def test_the_providers_error_reaches_the_admin_and_the_audit_entry_only(app, client, provider):
    connection_id = connect(provider)
    provider.refusal = NOT_OIDC
    response = app.test_client().get(f"/sso/{connection_id}/start", follow_redirects=True)
    page = response.get_data(as_text=True)
    assert sso_routes.SIGN_IN_FAILED in page and "not an OIDC" not in page
    assert "Application is not an OIDC application" in refusals()[-1]

    login(client)
    result = run_test(client, connection_id).get_json()
    assert "invalid_client: Application is not an OIDC application" in result["message"]
    assert "SaaS application" in result["message"]
    assert json.loads(refusals()[-1])["test"] is True


def test_provider_error_text_is_cleaned_cut_and_holds_no_secret():
    opaque = "eyJ" + "a" * 60
    text = oidc.provider_error("invalid_grant", f"bad\r\n\x1b code {opaque} s3cr3t " + "x " * 300,
                               ("s3cr3t",))
    assert text.startswith("invalid_grant: bad code *** *** x x")
    assert len(text) <= oidc.MAX_ERROR_LENGTH + 3 and text.isprintable()
    assert oidc.provider_error(None, {"a": 1}) == ""


def test_admin_default_without_mappings_is_warned_about(client, provider):
    connect(provider, default_access="admin")
    login(client)
    page = client.get("/settings/sso").get_data(as_text=True)
    assert 'class="small text-warning sso-everyone-admin"' in page
    assert 'data-copy="http://localhost/sso/' in page and "SaaS application" in page
    wipe()
    connect(provider, default_access="admin", admin_groups="net-admins")
    assert "sso-everyone-admin\"><i" not in client.get("/settings/sso").get_data(as_text=True)
