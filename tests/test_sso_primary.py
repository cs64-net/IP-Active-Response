"""SSO as the primary sign-in (Requirements 15.1 to 15.4) and refused SSO saves."""

import pytest

from conftest import PASSWORD, login, token
from database import get_db
from services import vault
from test_sso_connections import PUBLIC, SECRET, TENANT, entra, rows, text

AJAX = {"X-Requested-With": "XMLHttpRequest"}


@pytest.fixture(autouse=True)
def clean(app):
    def wipe():
        with get_db() as conn:
            conn.execute("DELETE FROM sso_connections")
            conn.execute("UPDATE app_settings SET public_url = '', sso_primary = 0 WHERE id = 1")
    wipe()
    yield
    wipe()


@pytest.fixture
def admin(client):
    csrf = login(client)

    def post(url, **data):
        return client.post(url, data={"csrf_token": csrf, **data}, follow_redirects=True)
    return post


def primary():
    with get_db() as conn:
        return conn.execute("SELECT sso_primary FROM app_settings WHERE id = 1").fetchone()[0]


def audited(action):
    with get_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = ?",
                            (action,)).fetchone()[0]


def login_page(app, query=""):
    return text(app.test_client().get(f"/login{query}"))


def login_page_of(visitor):
    return text(visitor.get("/login"))


def enabled_connection(admin):
    admin("/settings/sso/public-url", public_url=PUBLIC)
    admin("/settings/sso/connections", **entra())
    row_id = rows()[0]["id"]
    admin(f"/settings/sso/connections/{row_id}/enable")
    return row_id


def test_off_by_default_and_switched_by_an_admin_with_an_audit_entry(admin):
    assert primary() == 0
    on, off = (f"Turned SSO as the primary sign-in {state}" for state in ("on", "off"))
    before = audited(on), audited(off)
    admin("/settings/sso/primary", sso_primary="1")
    admin("/settings/sso/primary", sso_primary="1")  # no change, no second entry
    assert primary() == 1
    admin("/settings/sso/primary")
    assert primary() == 0
    assert (audited(on), audited(off)) == (before[0] + 1, before[1] + 1)


def test_operator_cannot_switch_it(app, client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash) "
                     "SELECT 'primary-op', password_hash FROM users WHERE username = 'analyst'")
    try:
        headers = {"X-CSRF-Token": login(client, "primary-op", PASSWORD)}
        response = client.post("/settings/sso/primary", headers=headers,
                               data={"sso_primary": "1"})
        assert response.status_code == 403 and primary() == 0
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM users WHERE username = 'primary-op'")


def test_the_connection_form_offers_the_same_setting(admin, client):
    admin("/settings/sso/connections", **entra(sso_primary_offered="1", sso_primary="1"))
    assert primary() == 1
    url = f"/settings/sso/connections/{rows()[0]['id']}"
    admin(url, **entra(client_secret=""))  # no marker: unchanged
    assert primary() == 1
    admin(url, **entra(client_secret="", sso_primary_offered="1"))
    assert primary() == 0


def test_login_page_folds_the_local_form_only_while_usable(app, admin):
    admin("/settings/sso/primary", sso_primary="1")
    assert 'id="local-login"' not in login_page(app)  # no connection

    row_id = enabled_connection(admin)
    page = login_page(app)
    assert '<details class="local-login" id="local-login">' in page
    assert page.index(f"/sso/{row_id}/start") < page.index('name="password"')
    assert 'id="local-login" open' in login_page(app, "?local=1")

    with get_db() as conn:  # a secret that cannot be decrypted
        conn.execute("UPDATE sso_connections SET secret_enc = ?",
                     (vault.encrypt(SECRET, "sso_connections", "secret_enc", row_id + 1),))
    assert 'id="local-login"' not in login_page(app)


def test_login_page_is_unchanged_while_off(app, admin):
    row_id = enabled_connection(admin)
    page = login_page(app, "?local=1")
    assert 'id="local-login"' not in page
    assert page.index('name="password"') < page.index(f"/sso/{row_id}/start")


def test_local_sign_in_works_and_a_failure_leaves_the_form_open(app, admin):
    admin("/settings/sso/primary", sso_primary="1")
    enabled_connection(admin)
    visitor = app.test_client()
    csrf = token(visitor)
    # The page's own hidden field, so that this works without JavaScript
    assert f'name="csrf_token" value="{csrf}"' in login_page_of(visitor)
    wrong = {"username": "analyst", "password": "wrong-password", "csrf_token": csrf}
    response = visitor.post("/login", data=wrong)
    assert response.headers["Location"].endswith("/login?local=1")
    page = text(visitor.get(response.headers["Location"]))
    assert 'id="local-login" open' in page and "Invalid username or password." in page
    csrf = token(visitor)  # the session may be renewed
    wrong["csrf_token"] = csrf
    assert visitor.post("/login", data=wrong, headers=AJAX).status_code == 401
    ok = visitor.post("/login", data={"username": "analyst", "password": PASSWORD,
                                    "csrf_token": csrf}, headers=AJAX)
    assert ok.get_json()["success"] is True


def test_a_refused_save_is_prominent_and_keeps_the_input(admin):
    admin("/settings/sso/connections", **entra())
    row_id = rows()[0]["id"]
    page = text(admin(f"/settings/sso/connections/{row_id}", **entra(
        name="Typed name", tenant="other.example.com", client_secret="",
        admin_groups="typed-group", sso_primary_offered="1", sso_primary="1")))
    assert 'class="alert alert-danger alert-dismissible' in page
    assert 'id="sso-not-saved"' in page and "because the issuer changes" in page
    for kept in ('value="Typed name"', 'value="other.example.com"', "typed-group</textarea>",
                 'name="sso_primary" value="1" checked', f'connections/{row_id}#connection-form"'):
        assert kept in page
    assert rows()[0]["name"] == "Work" and TENANT in rows()[0]["issuer"] and primary() == 0
    assert "was not kept" in text(admin(f"/settings/sso/connections/{row_id}",
                                        **entra(scopes="email")))
