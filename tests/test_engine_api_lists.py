"""Paged feed, DNS and honeypot lists (Requirements 18.6, 24.2, 24.3, 24.6 to 24.8).

**Validates: Requirements 18.6, 24.2, 24.3, 24.6, 24.7, 24.8**
"""
import pytest

from database import get_db
from services.honeypot_manager import HoneypotManager
from conftest import login

ROUTES = ["/api/feeds", "/api/dns-blocks", "/api/dashboard/honeypot-alerts",
          "/api/dashboard/honeypot"]
TABLES = ["feeds", "dns_block_entries", "honeypot_alerts", "honeypot_block_entries",
          "honeypot_instances"]


def _clear():
    with get_db() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")


@pytest.fixture
def rows(app):
    _clear()
    with get_db() as conn:
        conn.executemany("INSERT INTO feeds (name, url) VALUES (?, ?)",
                         [("alpha", "https://a.invalid/l"), ("beta_1", "https://b.invalid/l"),
                          ("Geo: XX", "https://g.invalid/l")])
        conn.executemany("INSERT INTO dns_block_entries (domain, dns_server) VALUES (?, ?)",
                         [("a.invalid", "192.0.2.1"), ("b.invalid", "192.0.2.2")])
        for i, name in enumerate(("trap", "lure"), 1):
            conn.execute("INSERT INTO honeypot_instances (id, name, ip_address, token_hash, token_prefix)"
                         " VALUES (?, ?, ?, 'h', 'p')", (i, name, f"192.0.2.{i}"))
        conn.executemany(
            "INSERT INTO honeypot_block_entries (ip_address, instance_id, service_name) VALUES (?, ?, ?)",
            [("203.0.113.1/32", 1, "ssh"), ("203.0.113.1/32", 2, "ftp"), ("203.0.113.2/32", 1, "ssh")])
        conn.executemany(
            "INSERT INTO honeypot_alerts (attacker_ip, service_name, instance_id, alert_timestamp,"
            " received_at) VALUES (?, 'ssh', 1, ?, ?)",
            [(ip, when, when) for ip, when in (("203.0.113.1/32", "2024-01-01 00:00:00"),
                                               ("203.0.113.1/32", "2024-01-03 00:00:00"),
                                               ("203.0.113.2/32", "2024-01-02 00:00:00"))])
    yield
    _clear()


@pytest.mark.parametrize("url", ROUTES)
def test_login_and_invalid_input(client, url):
    assert client.get(url).status_code == 302
    login(client)
    for query, value in (("page=0", "0"), ("page_size=501", "501"), ("sort=nope", "nope")):
        response = client.get(f"{url}?{query}")
        assert response.status_code == 400
        assert value in response.get_json()["message"]


def test_feeds_and_dns_pages(client, rows):
    login(client)
    data = client.get("/api/feeds?sort=name").get_json()
    assert [f["name"] for f in data["items"]] == ["alpha", "beta_1"]  # no geo feed
    assert (data["total"], data["page"], data["page_size"], data["pages"]) == (2, 1, 50, 1)
    assert client.get("/api/feeds?search=_").get_json()["total"] == 1
    data = client.get("/api/dns-blocks?sort=domain&page=2&page_size=1").get_json()
    assert [d["domain"] for d in data["items"]] == ["b.invalid"]
    assert data["pages"] == 2


def test_honeypot_blocked_has_one_item_per_ip(client, rows):
    login(client)
    data = client.get("/api/dashboard/honeypot").get_json()
    first = data["items"][0]
    assert (data["total"], data["blocked_total"]) == (2, 2)
    assert (first["ip_address"], first["hits"]) == ("203.0.113.1/32", 2)
    assert sorted(first["honeypots"]) == ["lure", "trap"]
    assert sorted(first["services"]) == ["ftp", "ssh"]
    assert "push_status" not in first and first["blocked"] is False
    data = client.get("/api/dashboard/honeypot?search=lure").get_json()
    assert (data["total"], data["blocked_total"]) == (1, 2)
    assert client.get("/api/dashboard/honeypot?search=zzz").get_json()["items"] == []


def test_alert_pages_and_cap(client, rows):
    login(client)
    data = client.get("/api/dashboard/honeypot-alerts?page_size=2&search=trap").get_json()
    assert (data["total"], data["pages"], len(data["items"])) == (3, 2, 2)
    assert data["items"][0]["received_at"] == "2024-01-03 00:00:00"
    with get_db() as conn:
        conn.executemany(
            "INSERT INTO honeypot_alerts (attacker_ip, service_name, instance_id, alert_timestamp)"
            " VALUES ('203.0.113.9/32', 'ssh', 1, '2024-01-01')", [()] * 10_000)
    HoneypotManager().cleanup_old_alerts()
    assert client.get("/api/dashboard/honeypot-alerts").get_json()["total"] == 10_000


@pytest.mark.parametrize("page, ids", [
    ("/feeds", ["feed-list"]), ("/dns-blocks", ["dns-list"]),
    ("/honeypot?search=%3C/script%3E", ["hp-alert-list", "hp-blocked-list"]),
    ("/dashboard", ["hpa-list", "hpb-list"]),
])
def test_pages_draw_the_lists(client, rows, page, ids):
    login(client)
    with get_db() as conn:  # the dashboard redirects while there is no device
        conn.execute("INSERT INTO managed_devices (hostname, device_type, ssh_port, ssh_username,"
                     " ssh_password) VALUES ('fw.invalid', 'linux', 22, 'u', 'p')")
    try:
        response = client.get(page)
        html = response.get_data(as_text=True)
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM managed_devices WHERE hostname = 'fw.invalid'")
    assert response.status_code == 200
    for element_id in ids:
        assert f'id="{element_id}"' in html
    assert 'matching "</script>' not in html


def test_feed_credentials_are_masked_and_survive_an_edit(client, rows):
    secret = "https://user:hunter2@c.invalid/l?apikey=abc123&format=txt"
    shown = "https://***@c.invalid/l?apikey=***&format=txt"
    with get_db() as conn:
        feed_id = conn.execute("INSERT INTO feeds (name, url) VALUES ('gamma', ?)",
                               (secret,)).lastrowid
    csrf = login(client)

    def stored():
        with get_db() as conn:
            return tuple(conn.execute("SELECT name, url FROM feeds WHERE id = ?",
                                      (feed_id,)).fetchone())

    def edit(**fields):
        client.post(f"/feeds/{feed_id}/edit", data={"csrf_token": csrf, **fields})

    assert client.get("/api/feeds?search=gamma").get_json()["items"][0]["url"] == shown
    # The search must not tell whether a guess at the credential is right
    assert client.get("/api/feeds?search=hunter2").get_json()["total"] == 0
    assert client.get("/api/feeds?search=abc123").get_json()["total"] == 0

    edit(name="delta", url=shown)
    assert stored() == ("delta", secret)
    edit(name="delta", url=shown.replace("/l?", "/other?"))  # would store "***"
    assert stored() == ("delta", secret)
    edit(name="delta", url="https://d.invalid/new")
    assert stored() == ("delta", "https://d.invalid/new")
