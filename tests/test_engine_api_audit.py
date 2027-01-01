"""Audit log view: ``GET /api/audit`` and its tab (Requirements 18.6, 24.1 to 24.3).

**Validates: Requirements 18.6, 24.1, 24.2, 24.3**
"""
import json

import pytest

from database import get_db
from conftest import login


@pytest.fixture
def entries(app):
    with get_db() as conn:
        conn.execute("DELETE FROM audit_log")
        conn.executemany(
            "INSERT INTO audit_log (timestamp, event_type, user, action, target_ips, details)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            [("2024-01-01 10:00:00", "block", "analyst", "Blocked 1 IP",
              json.dumps(["203.0.113.5/32"]), json.dumps({"note": "100%"})),
             ("2024-01-02 10:00:00", "unblock", None, "Unblocked 300 IPs",
              json.dumps([f"10.0.{i // 250}.{i % 250}/32" for i in range(300)]),
              json.dumps({"text": "x" * 2000}))],
        )
    yield
    with get_db() as conn:
        conn.execute("DELETE FROM audit_log")


def sign_in(client):
    """Log in, then drop the entry that the sign-in itself writes."""
    login(client)
    with get_db() as conn:
        conn.execute("DELETE FROM audit_log WHERE event_type = 'auth'")


def test_requires_login(client):
    response = client.get("/api/audit")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_page_shape_order_and_bounded_texts(client, entries):
    sign_in(client)
    data = client.get("/api/audit").get_json()
    assert (data["total"], data["page"], data["page_size"], data["pages"]) == (2, 1, 50, 1)
    newest = data["items"][0]
    assert set(newest) == {"id", "time", "event_type", "user", "action", "device",
                           "details", "target_ips", "ip_count"}
    assert (newest["time"], newest["event_type"]) == ("2024-01-02 10:00:00", "unblock")
    assert newest["ip_count"] == 300
    assert len(newest["details"]) == len(newest["target_ips"]) == 500


def test_paging_search_filter_and_sort(client, entries):
    sign_in(client)

    def types(query):
        return [i["event_type"] for i in client.get("/api/audit?" + query).get_json()["items"]]

    assert types("page=2&page_size=1") == ["block"]
    assert types("search=203.0.113.5") == ["block"]
    assert types("search=100%25") == ["block"]
    assert types("event_type=unblock") == ["unblock"]
    assert types("sort=time") == ["block", "unblock"]
    for sort in ("event_type", "user", "action", "device"):
        assert len(types("sort=-" + sort)) == 2


@pytest.mark.parametrize("query, value", [
    ("page=0", "0"), ("page_size=501", "501"), ("page=abc", "abc"), ("sort=id;drop", "id;drop"),
])
def test_invalid_input_is_400_naming_the_value(client, query, value):
    sign_in(client)
    response = client.get("/api/audit?" + query)
    assert response.status_code == 400
    assert value in response.get_json()["message"]


def test_operations_page_has_the_audit_tab(client, entries):
    sign_in(client)
    page = client.get("/operations").get_data(as_text=True)
    assert 'id="audit-list"' in page
    assert '["block", "unblock"]' in page
