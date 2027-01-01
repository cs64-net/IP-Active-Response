"""Roles: the users migration, the deny-by-default policy and session reload."""
import re
import sqlite3

import pytest
from werkzeug.exceptions import MethodNotAllowed, NotFound

from conftest import PASSWORD, login
from database import _ACCESS_CHECK, _ROLE_CHECK, get_db, init_db
from services import access_policy


@pytest.fixture
def operator(app, client):
    with get_db() as conn:
        conn.execute("INSERT INTO users (username, password_hash) "
                     "SELECT 'operator', password_hash FROM users WHERE username = 'analyst'")
    yield client, {"X-CSRF-Token": login(client, "operator", PASSWORD)}
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE username = 'operator'")


def set_role(role):
    with get_db() as conn:
        conn.execute("UPDATE users SET role = ? WHERE username = 'operator'", (role,))


def test_upgrade_makes_existing_accounts_admin_once(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    with conn:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)")
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('old', 'x')")
    conn.close()
    init_db(path)
    with get_db(path) as conn:
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('new', 'x')")
    init_db(path)
    with get_db(path) as conn:
        roles = dict(conn.execute("SELECT username, role FROM users").fetchall())
    assert roles == {"old": "admin", "new": "soc_operator"}


def test_policy_names_only_existing_endpoints(app):
    listed = (access_policy.PRIVILEGED_OPERATOR | access_policy.HONEYPOT_ADMIN_ONLY
              | access_policy.NO_SESSION_NEEDED)
    assert listed <= {rule.endpoint for rule in app.url_map.iter_rules()}


def test_every_honeypot_endpoint_is_classified(app):
    groups = [access_policy.PRIVILEGED_OPERATOR, access_policy.HONEYPOT_ADMIN_ONLY,
              access_policy.TOKEN, set(access_policy.API_PERMISSION)]
    for rule in app.url_map.iter_rules():
        if "honeypot" in rule.endpoint or "honeypot" in rule.rule:
            assert sum(rule.endpoint in group for group in groups) == 1, rule.endpoint


def test_upgrade_from_two_roles_allows_four_and_keeps_rows(tmp_path):
    path = str(tmp_path / "two.db")
    init_db(path)
    # Put the constraints back to what a database with two Roles has
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA writable_schema = ON")
    with conn:
        for new, old in ((_ROLE_CHECK, "('admin', 'soc_operator')"),
                         (_ACCESS_CHECK, "('none', 'soc_operator', 'admin')")):
            conn.execute("UPDATE sqlite_master SET sql = replace(sql, ?, ?)", (new, old))
    conn.close()
    with get_db(path) as conn:
        conn.execute("INSERT INTO sso_connections (name, preset, issuer, client_id, scopes) "
                     "VALUES ('c', 'generic', 'https://idp.invalid', 'id', 'openid')")
        conn.execute("INSERT INTO sso_group_mappings VALUES (1, 'ops', 'soc_operator')")
        conn.execute("INSERT INTO sso_users (connection_id, subject, role) "
                     "VALUES (1, 's', 'admin')")
        conn.execute("INSERT INTO users (username, password_hash) VALUES ('gone', 'x')")
        gone = conn.execute("SELECT id FROM users WHERE username = 'gone'").fetchone()[0]
        conn.execute("DELETE FROM users WHERE id = ?", (gone,))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE users SET role = 'honeypot_admin'")

    init_db(path)
    init_db(path)  # safe to run again
    with get_db(path) as conn:
        assert [tuple(r) for r in conn.execute("SELECT * FROM sso_group_mappings")] == [
            (1, "ops", "soc_operator")]
        assert conn.execute("SELECT role FROM sso_users").fetchone()[0] == "admin"
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        for role in access_policy.ROLES:
            conn.execute("UPDATE users SET role = ?", (role,))
            conn.execute("UPDATE sso_users SET role = ?", (role,))
            conn.execute("UPDATE sso_group_mappings SET role = ?", (role,))
            conn.execute("UPDATE sso_connections SET default_access = ?", (role,))
        new = conn.execute("INSERT INTO users (username, password_hash) VALUES ('n', 'x')")
        assert new.lastrowid > gone  # a removed account's ID is not given out again
        conn.execute("DELETE FROM sso_connections")  # the cascades still work
        assert not conn.execute("SELECT 1 FROM sso_users").fetchone()


@pytest.mark.parametrize('endpoint', ['devices.devices_page', 'some.new_route', ''])
def test_unlisted_endpoints_are_admin_only(endpoint):
    assert access_policy.role_allows('admin', endpoint)
    for role in access_policy.ROLES[1:]:
        assert not access_policy.role_allows(role, endpoint), role
    assert not access_policy.role_allows('other', endpoint)


@pytest.mark.parametrize("url", ["/devices", "/settings/general", "/settings/users", "/feeds", "/honeypot", "/users"])
def test_operator_is_refused_admin_pages(operator, url):
    client, _ = operator
    assert client.get(url).status_code == 403


def test_operator_changes_nothing_outside_its_role(operator):
    client, headers = operator
    for url, body in (("/users/add", {"username": "intruder", "password": "x" * 12}),
                      ("/users/change-password", {"username": "analyst",
                                                  "new_password": "x" * 12}),
                      ("/users/role", {"username": "operator", "role": "admin"}),
                      ("/users/remove", {"username": "analyst"}),
                      ("/api/v1/keys", {"name": "intruder"})):
        assert client.post(url, json=body, headers=headers).status_code == 403
    with get_db() as conn:
        assert not conn.execute("SELECT 1 FROM users WHERE username = 'intruder'").fetchone()
        assert not conn.execute("SELECT 1 FROM api_keys WHERE name = 'intruder'").fetchone()
    login(client)  # the Admin password is unchanged
    assert client.get("/users").status_code == 200


@pytest.mark.parametrize("url", ["/dashboard", "/dns-blocks", "/operations",
                                 "/api/dashboard", "/api/audit", "/api/operations",
                                 "/api/dashboard/honeypot", "/api/dashboard/honeypot-alerts"])
def test_operator_can_view(operator, url):
    client, _ = operator
    assert client.get(url).status_code == 200


def test_role_change_applies_on_the_next_request(operator):
    client, _ = operator
    assert client.get("/users").status_code == 403
    set_role("admin")
    assert client.get("/users").status_code == 200
    set_role("soc_operator")
    assert client.get("/users").status_code == 403

HONEYPOT_MARKUP = {  # control -> the lowest Role that gets it
    'data-bs-target="#hpWizard"': "privileged_soc_operator",
    'data-token-action="extend"': "privileged_soc_operator",
    'data-token-action="regenerate"': "privileged_soc_operator",
    'title="Delete instance"': "honeypot_admin",
    'id="honeypot-settings-form"': "honeypot_admin",
    "SIEM Forwarding:": "honeypot_admin",
    "title=\"Rebuild the offline bundle\"|Build Bundle": "honeypot_admin",
    'data-build-bundle>Build it now': "honeypot_admin",
    "/honeypot/unblock/": "honeypot_admin",
    "function testSyslog": "honeypot_admin",
}


@pytest.mark.parametrize("role", access_policy.ROLES[:3])
def test_honeypot_page_draws_only_what_the_role_can_use(app, operator, role):
    client, _ = operator
    set_role(role)
    with get_db() as conn:
        instance = conn.execute(
            "INSERT INTO honeypot_instances (name, ip_address, services, token_hash, "
            "token_prefix) VALUES ('role-pot', '192.0.2.77', '[]', 'x', 'x')").lastrowid
    try:
        html = client.get("/honeypot").get_data(as_text=True)
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM honeypot_instances WHERE id = ?", (instance,))
    rank = access_policy.ROLES.index
    for markup, lowest in HONEYPOT_MARKUP.items():
        assert bool(re.search(markup, html)) is (rank(role) <= rank(lowest)), (role, markup)
    endpoints = linked_endpoints(app, html)
    assert all(access_policy.role_allows(role, e) for e in endpoints), endpoints


def test_honeypot_admin_saves_and_returns_to_pages_it_can_open(operator):
    client, headers = operator
    set_role("honeypot_admin")
    assert client.get("/settings").location == "/settings/honeypot"
    page = client.get("/settings/honeypot").get_data(as_text=True)
    assert 'name="honeypot_server_url"' in page and 'href="/settings/account"' in page
    assert 'href="/settings/general"' not in page
    for url, data in (("/settings/honeypot-server", {"honeypot_server_url": ""}),
                      ("/honeypot/settings", {"honeypot_timeout": "3600"})):
        response = client.post(url, data=data, headers=headers)
        assert client.get(response.location).status_code == 200, url


def test_server_address_of_one_honeypot_leaves_the_setting(operator):
    client, headers = operator
    set_role("privileged_soc_operator")

    def central():
        with get_db() as conn:
            return conn.execute("SELECT honeypot_server_url FROM app_settings").fetchone()[0]

    before = central()
    response = client.post("/honeypot/instances/add", headers=headers, json={
        "name": "role-own-url", "ip_address": "192.0.2.78", "services": {"ssh": 2222},
        "server_url": "http://10.0.0.9:8000"})
    try:
        assert response.get_json()["soc_url"] == "http://10.0.0.9:8000"
        assert central() == before
        assert client.post("/settings/honeypot-server", headers=headers,
                           data={"honeypot_server_url": "10.0.0.9"}).status_code == 403
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM honeypot_instances WHERE name = 'role-own-url'")


# Task 5.3: pages draw only what the Role can use (Requirement 2.6)
OPERATOR_PAGES = ["/dashboard", "/dns-blocks", "/operations", "/devices"]  # the last is the 403 page
ADMIN_ONLY_MARKUP = {
    "/dashboard": ['id="refresh-all-btn"', 'id="clear-stats-btn"', 'id="refresh-yes-btn"',
                   "Manage Devices", "Add a device", "View all ", "dataset.unblock"],
    "/operations": ['id="dismiss-all-btn"', 'id="cancel-all-btn"'],
    "/dns-blocks": ['id="geo-blocking-section"', "/geo-blocks/", "Geo Blocks</"],
}


def linked_endpoints(app, html):
    """Endpoints of every link and form on the page, apart from static files."""
    adapter = app.url_map.bind("localhost")
    found = set()
    for attribute, url in re.findall(r'\b(href|action)="(/[^"#?]*)', html):
        methods = ("POST", "GET") if attribute == "action" else ("GET",)
        for method in methods:
            try:
                found.add(adapter.match(url, method=method)[0])
                break
            except (MethodNotAllowed, NotFound):
                pass
    return found - {"static"}


@pytest.mark.parametrize("url", OPERATOR_PAGES)
def test_operator_pages_hide_what_the_role_cannot_use(app, operator, url):
    client, _ = operator
    html = client.get(url).get_data(as_text=True)
    endpoints = linked_endpoints(app, html)
    assert "dns_blocks.index" in endpoints
    assert all(access_policy.role_allows("soc_operator", e) for e in endpoints), endpoints
    for markup in ADMIN_ONLY_MARKUP.get(url, []):
        assert markup not in html, markup
    if url == "/operations":
        assert re.findall(r"(?:retry|dismiss|cancelRow|cancelGroup): (\w+)", html) == ["false"] * 4


@pytest.mark.parametrize("url", sorted(ADMIN_ONLY_MARKUP))
def test_admin_pages_keep_every_control(client, url):
    login(client)
    with get_db() as conn:  # the Dashboard sends an Admin without devices elsewhere
        device = conn.execute("INSERT INTO managed_devices (hostname, device_type, block_method) "
                              "VALUES ('role-ui.invalid', 'linux', 'null_route')").lastrowid
    try:
        html = client.get(url).get_data(as_text=True)
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device,))
    for markup in ADMIN_ONLY_MARKUP[url]:
        assert markup in html, markup
    for entry in ("/devices", "/feeds", "/honeypot", "/settings", "/about"):
        assert f'href="{entry}"' in html, entry
    if url == "/operations":
        assert re.findall(r"(?:retry|dismiss|cancelRow|cancelGroup): (\w+)", html) == ["true"] * 4
