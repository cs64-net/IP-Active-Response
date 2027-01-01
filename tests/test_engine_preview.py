"""The Subscription preview routes (Requirement 23)."""

import subprocess

import pytest
import requests

from database import get_db
from services import feed_parser
from services.dns_block_manager import DNSBlockManager

from conftest import login, token

FEED_URL = "http://feeds.invalid/list.txt"
ROUTES = ("/feeds/preview", "/geo-blocks/preview", "/dns-blocks/preview")
TABLES = ("block_entries", "feeds", "feed_entries", "dns_block_entries",
          "dns_resolved_ips", "operation_queue", "audit_log")


@pytest.fixture
def user(client):
    client.environ_base["HTTP_X_CSRF_TOKEN"] = login(client)
    return client


def snapshot():
    with get_db() as conn:
        return {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")] for t in TABLES}


@pytest.fixture
def web(monkeypatch):
    """Map of URL fragment to body served; anything else answers 404."""
    pages = {}

    def get(url, **kwargs):
        response = requests.Response()
        body = next((b for k, b in pages.items() if k in url), None)
        response.status_code = 200 if body is not None else 404
        response._content = (body or "").encode()
        return response

    monkeypatch.setattr(feed_parser, "safe_get", get)
    return pages


@pytest.fixture
def dig(monkeypatch):
    answers = {}

    def run(self, domain, dns_server, record_type="A"):
        if record_type not in answers:
            raise subprocess.TimeoutExpired("dig", 10)
        return answers[record_type]

    monkeypatch.setattr(DNSBlockManager, "_execute_dig", run)
    return answers


@pytest.mark.parametrize("url", ROUTES)
def test_preview_needs_login_and_csrf_token(client, url):
    assert client.post(url, data={}).status_code == 400
    response = client.post(url, data={"csrf_token": token(client)})
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_feed_preview_counts_unique_entries_and_writes_nothing(user, web):
    web["list.txt"] = "192.0.2.1\n192.0.2.1\n198.51.100.0/24\n# note\nbogus\n"
    before = snapshot()
    body = user.post("/feeds/preview", data={"url": FEED_URL}).get_json()
    assert body["success"] and body["count"] == 2 and body["warn"] is False
    assert snapshot() == before


def test_feed_edit_preview_replaces_the_feeds_entries(user, web):
    web["list.txt"] = "".join(f"10.20.{i // 250}.{i % 250 + 1}\n" for i in range(501))
    with get_db() as conn:
        conn.execute("DELETE FROM block_entries")
        device = conn.execute(
            "INSERT INTO managed_devices (hostname, device_type) "
            "VALUES ('gcp.invalid', 'gcp_firewall')").lastrowid
        feed = conn.execute(
            "INSERT INTO feeds (name, url, refresh_interval) "
            "VALUES ('preview-edit', 'http://old.invalid/a', 3600)").lastrowid
        for i in range(10):
            ip = f"203.0.113.{i}/32"
            conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'x')", (ip,))
            conn.execute("INSERT INTO feed_entries (feed_id, ip_address) VALUES (?, ?)", (feed, ip))
    try:
        new = user.post("/feeds/preview", data={"url": FEED_URL}).get_json()
        web["list.txt"] = "".join(f"10.30.{i // 250}.{i % 250 + 1}\n" for i in range(500))
        edit = user.post("/feeds/preview", data={"url": FEED_URL, "id": feed}).get_json()
        added = user.post("/feeds/preview", data={"url": FEED_URL}).get_json()
        assert new["warn"] and new["limits"][0]["device_type"] == "gcp_firewall"
        # 500 entries reach GCP's limit; only a new feed adds them to the 10
        assert edit["warn"] is False and edit["devices_over"] == []
        assert [d["id"] for d in added["devices_over"]] == [device]
    finally:
        with get_db() as conn:
            conn.execute("DELETE FROM managed_devices WHERE id = ?", (device,))
            conn.execute("DELETE FROM feeds WHERE id = ?", (feed,))
            conn.execute("DELETE FROM block_entries")


@pytest.mark.parametrize("url, reason", [
    ("ftp://feeds.invalid/list.txt", "http or https"),
    ("http://127.0.0.1/list.txt", "disallowed address"),
    ("http://feeds.invalid/missing.txt", "404"),
    ("http://feeds.invalid/empty.txt", "zero valid IPs"),
])
def test_feed_preview_failure_gives_the_reason(user, web, monkeypatch, url, reason):
    if "127.0.0.1" in url:  # the real address check refuses before any request
        monkeypatch.undo()
    web["empty.txt"] = "# nothing\n"
    before = snapshot()
    response = user.post("/feeds/preview", data={"url": url})
    assert response.status_code == 400 and reason in response.get_json()["message"]
    assert snapshot() == before


def test_unknown_subscription_id(user):
    for url in ("/feeds/preview", "/dns-blocks/preview"):
        assert user.post(url, data={"id": "999999"}).status_code == 404


def test_geo_preview_sums_the_versions_and_reports_a_missing_one(user, web):
    web["ipblocks/data"] = "192.0.2.0/24\n198.51.100.0/24\n"
    request = {"country_code": "cn", "ip_versions": ["ipv4", "ipv6"]}
    before = snapshot()
    body = user.post("/geo-blocks/preview", json=request).get_json()
    assert body["count"] == 2 and "IPv6" in body["errors"][0]
    web["ipv6/ipaddresses"] = "2001:db8::/32\n"
    assert user.post("/geo-blocks/preview", json=request).get_json()["count"] == 3
    web.clear()
    assert user.post("/geo-blocks/preview", json=request).status_code == 400
    assert user.post("/geo-blocks/preview", json={"country_code": "zz"}).status_code == 400
    assert snapshot() == before


def test_dns_preview_counts_addresses_or_gives_the_reason(user, dig):
    form = {"domain": "example.com", "dns_server": "192.0.2.53"}
    before = snapshot()
    failed = user.post("/dns-blocks/preview", data=form)
    assert failed.status_code == 400 and "lookup failed" in failed.get_json()["message"]
    dig["A"] = "alias.example.com.\n192.0.2.1\n192.0.2.1\n"
    dig["AAAA"] = "2001:db8::1\n"
    assert user.post("/dns-blocks/preview", data=form).get_json()["count"] == 2
    bad = user.post("/dns-blocks/preview", data={**form, "dns_server": "resolver"})
    assert bad.status_code == 400
    assert snapshot() == before


@pytest.mark.parametrize("path, data", [
    ("/feeds/preview", {}),
    ("/feeds/add", {"name": "leaky", "refresh_interval": "3600"}),
])
def test_feed_errors_do_not_show_the_url_credentials(user, web, path, data):
    url = "http://user:Zq9userpass@feeds.invalid/Zq9path.txt?key=Zq9query"
    page = user.post(path, data={**data, "url": url}, follow_redirects=True).get_data(as_text=True)
    assert "404" in page and "feeds.invalid" in page
    assert not any(part in page for part in ("Zq9userpass", "Zq9path", "Zq9query"))
