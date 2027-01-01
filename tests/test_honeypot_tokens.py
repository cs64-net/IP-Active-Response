"""Honeypot token Lifetime, renewal and warnings (Requirements 8.1-8.7)."""

from datetime import datetime, timedelta, timezone

import pytest

from conftest import login
from database import get_db
from services import clock, guess_limits
from services.honeypot_manager import HoneypotManager

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
ALERT = "/api/v1/honeypot/alert"
HEARTBEAT = {"logtype": 1001, "src_host": ""}


@pytest.fixture
def now(monkeypatch):
    current = [NOW]
    monkeypatch.setattr(clock, "now", lambda: current[0])
    return current


@pytest.fixture
def admin(client, now):
    yield client, {"X-CSRF-Token": login(client)}
    with get_db() as conn:
        conn.execute("DELETE FROM honeypot_instances")


def register(admin, **extra):
    client, headers = admin
    return client.post("/honeypot/instances/add", headers=headers, json={
        "name": "decoy", "ip_address": "192.0.2.60", "services": {"ssh": 2222}, **extra})


def renew(admin, instance_id, action, **body):
    client, headers = admin
    return client.post(f"/honeypot/instances/{instance_id}/{action}", headers=headers, json=body)


def report(app, token):
    return app.test_client().post(ALERT, json=HEARTBEAT, headers={"X-Honeypot-Token": token})


def instance(instance_id):
    return HoneypotManager(db_path=None).get_instance(instance_id)


def test_registration_defaults_to_30_days(admin):
    body = register(admin).get_json()
    assert body["token_expires_at"] == "2027-01-31 12:00:00"
    shown = instance(body["id"])
    assert (shown["time_left"], shown["expired"], shown["expiring_soon"]) == ("30 d 0 h left", False, False)


@pytest.mark.parametrize("days", [0, 366, 1.5, "30", None, True])
def test_registration_refuses_a_bad_lifetime(admin, days):
    assert register(admin, lifetime_days=days).status_code == 400
    assert HoneypotManager(db_path=None).get_all_instances() == []


def test_an_expired_token_is_refused_everywhere_and_not_counted_as_a_guess(app, admin, now):
    token = register(admin, lifetime_days=1).get_json()["token"]
    now[0] = NOW + timedelta(days=1, seconds=-1)
    assert report(app, token).status_code == 200

    now[0] = NOW + timedelta(days=1)
    with get_db() as conn:
        before = conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0]
    for _ in range(25):
        response = app.test_client().post(ALERT, headers={"X-Honeypot-Token": token},
                                          json={"logtype": 4002, "src_host": "203.0.113.9"})
        assert (response.status_code, response.get_json()["message"]) == (401, "Honeypot token expired")
    for name in ("bundle", "config"):
        response = app.test_client().get(f"/api/v1/honeypot/offline/{name}",
                                         headers={"X-Honeypot-Token": token})
        assert response.get_json()["message"] == "Honeypot token expired"
    with get_db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM block_entries").fetchone()[0] == before
    assert guess_limits.credentials.retry_after("127.0.0.1") == 0


def test_extend_keeps_the_token_and_counts_from_now(app, admin, now):
    body = register(admin, lifetime_days=1).get_json()
    now[0] = NOW + timedelta(days=5)
    response = renew(admin, body["id"], "extend", lifetime_days=10)
    assert response.get_json() == {"success": True, "token_expires_at": "2027-01-16 12:00:00"}
    assert report(app, body["token"]).status_code == 200


def test_regenerate_ends_the_previous_token(app, admin):
    body = register(admin).get_json()
    response = renew(admin, body["id"], "regenerate", lifetime_days=365)
    assert response.headers["Cache-Control"] == "no-store"
    new = response.get_json()["token"]
    assert new != body["token"]
    assert report(app, body["token"]).status_code == 401
    assert report(app, new).status_code == 200
    # Shown once: no page carries it afterwards
    assert new not in admin[0].get("/honeypot").get_data(as_text=True)


def test_renewal_refuses_bad_lifetimes_and_unknown_instances(admin):
    body = register(admin).get_json()
    for action in ("extend", "regenerate"):
        assert renew(admin, body["id"], action, lifetime_days=366).status_code == 400
        assert renew(admin, 999999, action, lifetime_days=30).status_code == 404
    assert instance(body["id"])["token_expires_at"] == body["token_expires_at"]


def test_admins_are_warned_from_7_days_before_expiry(admin, now):
    client = admin[0]
    register(admin)
    now[0] = NOW + timedelta(days=22, hours=23)
    assert 'id="token-warnings"' not in client.get("/honeypot").get_data(as_text=True)

    for days, text in ((23, "token expires in 7 d 0 h"), (31, "token expired")):
        now[0] = NOW + timedelta(days=days)
        # The Dashboard shows only with a device registered
        with get_db() as conn:
            conn.execute("INSERT INTO managed_devices (device_type, hostname)"
                         " VALUES ('linux', 'warn.invalid')")
        try:
            for page in ("/honeypot", "/dashboard"):
                html = client.get(page).get_data(as_text=True)
                assert 'id="token-warnings"' in html and text in html, page
        finally:
            with get_db() as conn:
                conn.execute("DELETE FROM managed_devices WHERE hostname = 'warn.invalid'")


def test_a_soc_operator_sees_no_warning_and_cannot_renew(admin, now):
    client = admin[0]
    body = register(admin, lifetime_days=1).get_json()
    with get_db() as conn:
        conn.execute("UPDATE users SET role = 'soc_operator' WHERE username = 'analyst'")
    try:
        page = client.get("/dashboard")
        assert page.status_code == 200 and 'id="token-warnings"' not in page.get_data(as_text=True)
        for action in ("extend", "regenerate"):
            assert renew(admin, body["id"], action, lifetime_days=30).status_code == 403
    finally:
        with get_db() as conn:
            conn.execute("UPDATE users SET role = 'admin' WHERE username = 'analyst'")


@pytest.mark.parametrize("role", ["honeypot_admin", "privileged_soc_operator"])
def test_roles_that_can_extend_are_warned(admin, now, role):
    """Requirement 14.6."""
    client = admin[0]
    body = register(admin, lifetime_days=1).get_json()
    with get_db() as conn:
        conn.execute("UPDATE users SET role = ? WHERE username = 'analyst'", (role,))
    try:
        for page in ("/honeypot", "/dashboard"):
            response = client.get(page)  # no redirect to Devices, which is Admin only
            assert response.status_code == 200, page
            assert 'id="token-warnings"' in response.get_data(as_text=True), page
        assert renew(admin, body["id"], "extend", lifetime_days=30).status_code == 200
    finally:
        with get_db() as conn:
            conn.execute("UPDATE users SET role = 'admin' WHERE username = 'analyst'")


def test_admins_are_warned_on_the_dashboard_with_no_devices(admin, now):
    client = admin[0]
    register(admin, lifetime_days=1)
    with get_db() as conn:
        conn.execute("DELETE FROM managed_devices")
    page = client.get("/dashboard")
    assert page.status_code == 200 and 'id="token-warnings"' in page.get_data(as_text=True)
