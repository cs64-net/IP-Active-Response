"""Audit of sign-ins, access changes and refusals (Requirements 11.1 to 11.4).

**Validates: Requirements 11.1, 11.2, 11.3, 11.4**
"""
import json
import logging

import pytest
import requests

from clock_fake import FakeClock
from conftest import PASSWORD, login, token
from database import get_db
from oidc_fake import CLIENT_ID, CLIENT_SECRET, Provider
from routes import auth_routes, sso_routes
from services import access_audit, redaction
from services.feed_parser import FeedParser

SOURCE = "127.0.0.1"
OPERATOR = "audit-operator"
OPERATOR_PASSWORD = "operator-password-1"


def entries(event_type=None):
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    return [{**dict(r), "details": json.loads(r["details"] or "{}")} for r in rows
            if event_type in (None, r["event_type"])]


def stored_text():
    with get_db() as conn:
        return str([tuple(r) for r in conn.execute("SELECT * FROM audit_log")])


def wipe():
    with get_db() as conn:
        conn.execute("DELETE FROM audit_log")
        conn.execute("DELETE FROM users WHERE username = ?", (OPERATOR,))
        conn.execute("DELETE FROM api_keys")
        conn.execute("DELETE FROM feeds")
        conn.execute("DELETE FROM honeypot_instances")
        conn.execute("DELETE FROM sso_connections")
        conn.execute("UPDATE app_settings SET public_url = '' WHERE id = 1")
    sso_routes._flow_limiter._attempts.clear()
    access_audit.clear()


@pytest.fixture(autouse=True)
def clean(app):
    wipe()
    yield
    wipe()


def sign_in(client, username, password):
    return client.post("/login", headers={"X-Requested-With": "XMLHttpRequest"},
                       data={"username": username, "password": password,
                             "csrf_token": token(client)})


def admin_post(client, url, csrf, **kwargs):
    return client.post(url, headers={"X-CSRF-Token": csrf}, **kwargs)


def test_local_sign_ins_record_account_method_and_source(client):
    sign_in(client, "analyst", PASSWORD)
    sign_in(client, "analyst", "wrong-password-1")
    sign_in(client, "typed-a-password-here", "x")

    found = [(e["action"], e["user"], e["details"]["method"], e["details"]["source"],
              e["details"].get("reason")) for e in entries("auth")]
    assert found == [
        ("Sign-in succeeded", "analyst", "local", SOURCE, None),
        ("Sign-in failed", "analyst", "local", SOURCE, "wrong password"),
        ("Sign-in failed", None, "local", SOURCE, "unknown account"),
    ]
    for secret in (PASSWORD, "wrong-password-1", "typed-a-password-here"):
        assert secret not in stored_text()


def test_user_and_key_changes_name_the_admin_without_secrets(client):
    csrf = login(client)
    admin_post(client, "/users/add", csrf, json={
        "username": OPERATOR, "password": OPERATOR_PASSWORD, "role": "soc_operator"})
    admin_post(client, "/users/role", csrf, json={"username": OPERATOR, "role": "admin"})
    admin_post(client, "/users/change-password", csrf,
               json={"username": OPERATOR, "new_password": "replacement-password-1"})
    admin_post(client, "/users/remove", csrf, json={"username": OPERATOR})
    created = admin_post(client, "/api/v1/keys", csrf, json={
        "name": "siem", "permissions": ["view"], "lifetime_days": 7}).get_json()
    with get_db() as conn:
        key_id = conn.execute("SELECT id FROM api_keys").fetchone()[0]
    client.delete(f"/api/v1/keys/{key_id}", headers={"X-CSRF-Token": csrf})

    changes = entries("access_change")
    assert [e["action"] for e in changes] == [
        f"Created user '{OPERATOR}'", f"Changed the role of user '{OPERATOR}'",
        f"Set the password of user '{OPERATOR}'", f"Removed user '{OPERATOR}'",
        "Created API key 'siem'", "Revoked API key 'siem'"]
    assert {e["user"] for e in changes} == {"analyst"}
    assert (changes[1]["details"]["old_role"], changes[1]["details"]["role"]) == (
        "soc_operator", "admin")
    text = stored_text()
    for secret in (OPERATOR_PASSWORD, "replacement-password-1", created["key"],
                   created["key"][:8]):
        assert secret not in text


def test_refusals_for_role_and_api_permission(client, app):
    csrf = login(client)
    admin_post(client, "/users/add", csrf, json={
        "username": OPERATOR, "password": OPERATOR_PASSWORD, "role": "soc_operator"})
    key = admin_post(client, "/api/v1/keys", csrf, json={
        "name": "reader", "permissions": ["view"]}).get_json()["key"]

    operator = app.test_client()
    auth_routes._login_limiter._attempts.clear()
    login(operator, OPERATOR, OPERATOR_PASSWORD)
    with get_db() as conn:  # the helper's own visit to /devices was refused
        conn.execute("DELETE FROM audit_log")
    assert operator.get("/settings/users").status_code == 403
    caller = app.test_client()
    assert caller.post("/api/v1/block", json={"ip": "192.0.2.1"},
                       headers={"X-API-Key": key}).status_code == 403
    assert caller.get("/api/v1/blocklist",
                      headers={"X-API-Key": "soc_not-a-key"}).status_code == 401

    role, permission, invalid = entries("access_refused")
    assert (role["user"], role["details"]["endpoint"]) == (OPERATOR, "settings.section")
    assert permission["user"] == "api:analyst:reader"
    assert permission["details"]["required"] == "Add_IPs"
    assert (invalid["user"], invalid["details"]["reason"]) == (None, "invalid or revoked")
    assert key not in stored_text() and "soc_not-a-key" not in stored_text()


def test_repeated_anonymous_failures_are_counted_not_stored(app, monkeypatch):
    clock = FakeClock().install(monkeypatch)

    def fail(source, times):
        with app.test_request_context(environ_base={"REMOTE_ADDR": source}):
            for _ in range(times):
                access_audit.failure(access_audit.SIGN_IN, "Sign-in failed")

    fail("192.0.2.1", 1000)
    rows = entries()
    assert len(rows) == access_audit.PER_SOURCE + 1
    assert rows[-1]["details"] == {"not_recorded_at_least": 512, "source": "192.0.2.1"}

    # Many sources together are bounded too
    for n in range(400):
        fail(f"198.51.{n // 250}.{n % 250}", 1)
    assert len(entries()) <= access_audit.ANONYMOUS_TOTAL + 2

    # A new window records again and completes the old count
    clock.advance(access_audit.WINDOW.total_seconds())
    before = len(entries())
    fail("192.0.2.1", 1)
    assert len(entries()) == before + 1
    assert entries()[access_audit.PER_SOURCE]["details"]["not_recorded"] == 980


def test_api_created_list_and_honeypot_name_the_key(client, app, monkeypatch):
    monkeypatch.setattr(FeedParser, "fetch_and_parse",
                        lambda self, url: self.parse_content("192.0.2.10\n"))
    csrf = login(client)
    key = admin_post(client, "/api/v1/keys", csrf, json={
        "name": "auto", "permissions": ["add_lists", "add_honeypots"]}).get_json()["key"]
    caller = app.test_client()
    headers = {"X-API-Key": key}
    feed = caller.post("/api/v1/feeds", headers=headers, json={
        "name": "audit-feed", "url": "https://feed.invalid/list/s3cretpath?key=s3cretquery",
        "enabled": False})
    assert feed.status_code == 200, feed.get_data(as_text=True)
    honeypot = caller.post("/api/v1/honeypot/instances", headers=headers, json={
        "name": "audit-hp", "ip_address": "192.0.2.40", "services": {"ssh": 2222}})
    assert honeypot.status_code == 200, honeypot.get_data(as_text=True)

    by_action = {e["action"]: e for e in entries()}
    for action in ("Feed 'audit-feed' created",
                   "Registered honeypot instance 'audit-hp' (192.0.2.40)"):
        assert by_action[action]["user"] == "api:analyst:auto"
    assert by_action["Feed 'audit-feed' created"]["details"]["url"] == "https://feed.invalid/***"
    for secret in ("s3cretpath", "s3cretquery", honeypot.get_json()["token"]):
        assert secret not in stored_text()


def test_feed_fetch_errors_leave_no_url_credentials_in_logs(monkeypatch, caplog):
    url = "https://user:s3cretpass@feed.invalid/s3cretpath?key=s3cretquery"

    def refuse(bust_url, **kwargs):
        raise requests.exceptions.ConnectionError(
            f"Max retries exceeded with url: /s3cretpath?key=s3cretquery for {bust_url}")

    monkeypatch.setattr("services.feed_parser.safe_get", refuse)
    with caplog.at_level(logging.INFO), pytest.raises(Exception) as error:
        FeedParser(None).fetch_and_parse(url)

    assert "s3cret" not in caplog.text
    assert "s3cret" not in redaction.feed_error(error.value, url)
    assert "feed.invalid" in caplog.text


def test_sso_sign_in_and_connection_changes(client, app):
    provider = Provider()
    try:
        csrf = login(client)
        admin_post(client, "/settings/sso/public-url", csrf,
                   data={"public_url": "http://localhost"})
        form = {"preset": "generic", "name": "Work", "issuer": provider.issuer,
                "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
                "scopes": "openid email profile", "group_claim": "groups",
                "default_access": "soc_operator"}
        admin_post(client, "/settings/sso/connections", csrf, data=form)
        with get_db() as conn:
            connection_id = conn.execute("SELECT id FROM sso_connections").fetchone()[0]
        base = f"/settings/sso/connections/{connection_id}"
        admin_post(client, base + "/enable", csrf)

        user = app.test_client()
        start = user.get(f"/sso/{connection_id}/start")
        code, state = provider.authorize(start.location)
        user.get(f"/sso/{connection_id}/callback?code={code}&state={state}")

        admin_post(client, base, csrf, data={**form, "admin_groups": "secops",
                                             "client_secret": "replaced-secret"})
        admin_post(client, base + "/remove", csrf)
    finally:
        provider.close()

    success = entries("auth")[-1]
    assert success["action"] == "Sign-in succeeded" and success["user"]
    assert (success["details"]["method"], success["details"]["source"]) == ("sso", SOURCE)
    changes = entries("access_change")
    assert [e["action"] for e in changes] == [
        "Changed the Public URL", "Added SSO connection 'Work'",
        "Enabled SSO connection 'Work'", "Changed SSO connection 'Work'",
        "Removed SSO connection 'Work'"]
    assert {e["user"] for e in changes} == {"analyst"}
    assert changes[3]["details"]["changes"]["admin_groups"]["new"] == "secops"
    assert changes[3]["details"]["secret_replaced"] is True
    for secret in (CLIENT_SECRET, "replaced-secret", code, state):
        assert secret not in stored_text()
