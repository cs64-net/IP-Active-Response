"""API key permissions, Lifetime and expiry (Requirements 6.1-6.4, 6.7, 6.8, 7.1-7.4)."""
from datetime import datetime, timedelta, timezone

import pytest

from conftest import login
from database import get_db
from services import access_policy, clock

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
# Endpoint -> request; the bodies are invalid, so an allowed request changes nothing
REQUESTS = {
    "external_api.block_ip": ("POST", "/api/v1/block"),
    "external_api.block_bulk": ("POST", "/api/v1/block/bulk"),
    "external_api.unblock_ip": ("POST", "/api/v1/unblock"),
    "honeypot.api_instances": ("GET", "/api/v1/honeypot/instances"),
}


@pytest.fixture
def admin(client, monkeypatch):
    monkeypatch.setattr(clock, "now", lambda: NOW)
    yield client, {"X-CSRF-Token": login(client)}
    with get_db() as conn:
        conn.execute("DELETE FROM api_keys")


def create(admin, **body):
    client, headers = admin
    return client.post("/api/v1/keys", json={"name": "siem", **body}, headers=headers)


def send(app, endpoint, key):
    method, url = REQUESTS[endpoint]
    return app.test_client().open(url, method=method, headers={"X-API-Key": key},
                                  json={} if method == "POST" else None)


@pytest.mark.parametrize("body", [
    {}, {"permissions": []}, {"permissions": "view"}, {"permissions": ["view", "root"]},
    {"permissions": [1]},
    *({"permissions": ["view"], "lifetime_days": days} for days in (0, 366, 1.5, "30", None)),
])
def test_creation_refuses_missing_permissions_and_bad_lifetimes(admin, body):
    assert create(admin, **body).status_code == 400
    with get_db() as conn:
        assert not conn.execute("SELECT 1 FROM api_keys").fetchone()


def test_lifetime_defaults_to_30_days_and_the_list_shows_what_remains(admin, monkeypatch):
    client, _ = admin
    assert create(admin, permissions=["delete_ips", "view"]).status_code == 200
    (key,) = client.get("/api/v1/keys").get_json()["keys"]
    assert key["permissions"] == ["View", "Delete_IPs"]
    assert key["expires_at"] == "2027-01-31 12:00:00"
    assert key["remaining_seconds"] == 30 * 86400
    assert not key["expiring_soon"] and not key["expired"]
    for later, soon, expired in ((timedelta(days=23, seconds=-1), False, False),
                                 (timedelta(days=23), True, False),
                                 (timedelta(days=30), True, True)):
        monkeypatch.setattr(clock, "now", lambda: NOW + later)
        (key,) = client.get("/api/v1/keys").get_json()["keys"]
        assert (key["expiring_soon"], key["expired"]) == (soon, expired), later


@pytest.mark.parametrize("held", ["view", "add_ips", "delete_ips"])
def test_a_key_reaches_only_the_endpoints_of_its_permissions(app, admin, held):
    key = create(admin, permissions=[held]).get_json()["key"]
    for endpoint in REQUESTS:
        needed = access_policy.API_PERMISSION[endpoint]
        response = send(app, endpoint, key)
        if needed == held:
            assert response.status_code in (200, 400), endpoint
        else:
            name = access_policy.PERMISSIONS[needed]
            assert response.status_code == 403, endpoint
            assert response.get_json()["required_permission"] == name
            assert name in response.get_json()["message"]


def test_an_endpoint_without_a_permission_entry_is_refused(app, admin, monkeypatch):
    key = create(admin, permissions=list(access_policy.PERMISSIONS)).get_json()["key"]
    monkeypatch.delitem(access_policy.API_PERMISSION, "external_api.block_ip")
    assert send(app, "external_api.block_ip", key).status_code == 403


def test_an_expired_key_is_401_and_is_not_counted_as_a_guess(app, admin, monkeypatch):
    key = create(admin, permissions=["view"], lifetime_days=1).get_json()["key"]
    monkeypatch.setattr(clock, "now", lambda: NOW + timedelta(days=1))
    for _ in range(25):
        response = send(app, "honeypot.api_instances", key)
        assert response.status_code == 401
        assert "expired" in response.get_json()["message"]
    with get_db() as conn:
        assert conn.execute("SELECT last_used_at FROM api_keys").fetchone()[0] is None


def test_the_settings_page_offers_every_permission_and_30_days(admin):
    html = admin[0].get("/settings/api").get_data(as_text=True)
    for value, name in access_policy.PERMISSIONS.items():
        assert f'value="{value}"' in html and f"<code>{name}</code>" in html
    assert 'id="api-key-lifetime" value="30" min="1" max="365"' in html
