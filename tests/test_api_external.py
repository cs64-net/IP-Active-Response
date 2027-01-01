"""External API reading, List creation and Honeypot registration (Requirements 6.2, 6.5, 6.6)."""
import pytest

from conftest import login
from database import get_db
from services.dns_block_manager import DNSBlockManager
from services.feed_parser import FeedParser
from services.feed_types import FeedFetchError

FEED_URL = "https://user:pw-secret@feed.invalid/path-secret/list.txt?token=query-secret"
SECRETS = ("pw-secret", "path-secret", "query-secret")
TABLES = ("api_keys", "feeds", "dns_block_entries", "honeypot_instances", "block_entries")


@pytest.fixture
def api(app, client):
    """Call the external API with a key that holds the given permissions."""
    headers = {"X-CSRF-Token": login(client)}

    def with_key(*permissions):
        key = client.post("/api/v1/keys", headers=headers,
                          json={"name": "siem", "permissions": list(permissions)}
                          ).get_json()["key"]

        def call(method, url, **kwargs):
            # A new client: no session cookie and no CSRF token
            return app.test_client().open(url, method=method,
                                          headers={"X-API-Key": key}, **kwargs)
        return call

    yield with_key
    with get_db() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")


def count(table):
    with get_db() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_feed_and_dns_block_are_created_and_listed_without_url_credentials(api, monkeypatch):
    monkeypatch.setattr(FeedParser, "fetch_and_parse",
                        lambda self, url: self.parse_content("192.0.2.10\n"))
    monkeypatch.setattr(DNSBlockManager, "_execute_dig", lambda *a, **k: "192.0.2.20\n")
    call = api("add_lists", "view")

    feed = call("POST", "/api/v1/feeds", json={"name": "intel", "url": FEED_URL})
    dns = call("POST", "/api/v1/dns-blocks",
               json={"domain": "bad.example.com", "dns_server": "192.0.2.53"})
    assert (feed.status_code, dns.status_code) == (200, 200), (feed.json, dns.json)
    assert feed.json["list"]["source"] == "https://feed.invalid"

    listed = call("GET", "/api/v1/lists?sort=name")
    assert [(i["type"], i["name"]) for i in listed.json["items"]] == [
        ("dns_block", "bad.example.com"), ("feed", "intel")]
    duplicate = call("POST", "/api/v1/feeds", json={"name": "again", "url": FEED_URL})
    assert duplicate.status_code == 400
    for response in (feed, listed, duplicate):
        assert not any(secret in response.get_data(as_text=True) for secret in SECRETS)
    # A search cannot be used to probe the URL
    assert call("GET", "/api/v1/lists?search=query-secret").json["total"] == 0

    page = call("GET", "/api/v1/blocklist?page_size=1&sort=ip").json
    assert (page["total"], page["pages"]) == (2, 2)
    assert [i["ip_address"] for i in page["items"]] == ["192.0.2.10/32"]
    assert call("GET", "/api/v1/blocklist?page_size=501").status_code == 400


def test_a_failed_test_fetch_does_not_quote_the_url(api, monkeypatch):
    def refuse(self, url):
        raise FeedFetchError(f"Error fetching {url}")
    monkeypatch.setattr(FeedParser, "fetch_and_parse", refuse)
    response = api("add_lists")("POST", "/api/v1/feeds", json={"name": "x", "url": FEED_URL})
    assert response.status_code == 400
    assert not any(secret in response.get_data(as_text=True) for secret in SECRETS)
    assert count("feeds") == 0


@pytest.mark.parametrize("url, body", [
    ("/api/v1/feeds", []),
    ("/api/v1/feeds", {"name": "x", "url": "http://127.0.0.1/list.txt"}),  # URL guard
    ("/api/v1/feeds", {"name": 1, "url": "https://feed.invalid/l"}),
    ("/api/v1/feeds", {"name": "x", "url": "https://feed.invalid/l", "enabled": "no"}),
    ("/api/v1/dns-blocks", {"domain": "not a domain", "dns_server": "192.0.2.53"}),
    ("/api/v1/dns-blocks", {"domain": "a.example.com", "dns_server": "192.0.2.53",
                            "refresh_interval": "60"}),
    ("/api/v1/honeypot/instances", []),
    ("/api/v1/honeypot/instances", {"name": "hp", "ip_address": "nope"}),
])
def test_invalid_input_creates_nothing(api, url, body):
    response = api("add_lists", "add_honeypots")("POST", url, json=body)
    assert response.status_code == 400, response.get_data(as_text=True)
    assert count("feeds") + count("dns_block_entries") + count("honeypot_instances") == 0


def test_registration_issues_a_working_token_that_reading_does_not_return(api, app):
    call = api("add_honeypots", "view")
    created = call("POST", "/api/v1/honeypot/instances", json={
        "name": "hp1", "ip_address": "192.0.2.30", "services": {"ssh": 2222}})
    assert created.status_code == 200, created.get_data(as_text=True)
    token = created.json["token"]
    heartbeat = app.test_client().post("/api/v1/honeypot/alert", json={"logtype": 1001,
                                       "src_host": ""}, headers={"X-Honeypot-Token": token})
    assert heartbeat.status_code == 200
    listed = call("GET", "/api/v1/honeypot/instances")
    assert listed.json["instances"][0]["name"] == "hp1"
    assert token not in listed.get_data(as_text=True)


def test_operation_status_and_bounded_alert_pages(api):
    call = api("view", "add_ips")
    operation = call("POST", "/api/v1/block", json={"ip": "192.0.2.40"}).json["operation_id"]
    found = call("GET", f"/api/v1/operations/{operation}")
    # With no devices an operation has no queue rows, so there is nothing to report
    assert found.status_code in (200, 404)
    assert call("GET", "/api/v1/operations/unknown").status_code == 404
    alerts = call("GET", "/api/v1/honeypot/alerts?per_page=0&page=-5")
    assert alerts.status_code == 200 and alerts.json["page"] == 1
    assert call("GET", "/api/v1/honeypot/alerts?per_page=100000&page=" + "9" * 30
                ).status_code == 200
