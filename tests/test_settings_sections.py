"""Settings sections and the account page (Requirements 9.1 to 9.5)."""
import html

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from config import Config
from conftest import PASSWORD, login
from database import get_db
from routes.settings_routes import SECTIONS


@pytest.fixture
def operator(app, client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash) "
                     "SELECT 'sections-op', password_hash FROM users WHERE username = 'analyst'")
    yield client, {"X-CSRF-Token": login(client, "sections-op", PASSWORD)}
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username = 'sections-op'")


def page(client, url):
    response = client.get(url)
    assert response.status_code == 200, url
    return html.unescape(response.get_data(as_text=True))


def test_the_requirement_names_every_section():
    assert SECTIONS == ("general", "engine", "security", "users", "sso",
                        "slack",  # added by the slack-integration spec
                        "honeypot", "api")


def test_admin_gets_each_section_with_the_navigation(client):
    login(client)
    assert client.get("/settings").location == "/settings/general"
    for name in SECTIONS:
        text = page(client, f"/settings/{name}")
        for other in SECTIONS:
            assert f'href="/settings/{other}"' in text, (name, other)
        assert f'nav-link active" href="/settings/{name}"' in text
    assert client.get("/settings/nothing").status_code == 404


@pytest.mark.parametrize("url, data, section", [
    ("/settings/update", {"default_object_name": "SOC_BLOCKLIST"}, "general"),
    ("/settings/update", {"default_object_name": "1 bad"}, "general"),
    ("/settings/update", {"monitor_interval": "120"}, "engine"),
    ("/settings/update", {"monitor_interval": "-1"}, "engine"),
    ("/settings/connection-security", {}, "security"),
    ("/settings/forget-host-keys", {}, "security"),
    ("/settings/honeypot-server", {"honeypot_server_url": ""}, "honeypot"),
    ("/settings/honeypot-server", {"honeypot_server_url": "not a url"}, "honeypot"),
])
def test_saving_returns_to_the_same_section(client, url, data, section):
    csrf = login(client)
    response = client.post(url, data={**data, "csrf_token": csrf})
    assert response.location == f"/settings/{section}"


def test_operator_has_only_the_account_section(operator):
    client, headers = operator
    assert client.get("/settings").location == "/settings/account"
    text = page(client, "/settings/account")
    assert 'id="account-password-form"' in text
    assert not any(f'href="/settings/{name}"' in text for name in SECTIONS)
    for name in SECTIONS:
        assert client.get(f"/settings/{name}").status_code == 403


def test_operator_changes_the_own_password_from_the_account_page(operator):
    client, headers = operator
    response = client.post("/users/change-password", headers=headers,
                           json={"current_password": PASSWORD, "new_password": PASSWORD + "-2"})
    assert response.get_json()["success"]
    assert page(client, "/settings/account")  # still signed in


@pytest.mark.parametrize("configured, warned", [("", True), ("a-real-secret-key", False)])
def test_security_warns_when_the_key_is_beside_the_database(client, monkeypatch,
                                                           configured, warned):
    login(client)
    monkeypatch.setattr(Config, "SECRET_KEY", configured)
    assert ('id="secret-key-warning"' in page(client, "/settings/security")) is warned


@settings(max_examples=25, deadline=None)
@given(name=st.text(st.characters(codec="ascii", categories=("L", "N", "P")), min_size=1)
       .filter(lambda s: s not in SECTIONS + ("account",) and "/" not in s and s.strip(".")))
def test_other_section_addresses_change_nothing_and_are_not_found(app, name):
    """**Validates: Requirements 9.2**"""
    client = app.test_client()
    login(client)
    response = client.get(f"/settings/{name}")
    # "?" and "#" end the path, and two GET data addresses share the prefix
    if not set("?#") & set(name) and name not in ("engine-config", "protected-ranges"):
        assert response.status_code == 404
