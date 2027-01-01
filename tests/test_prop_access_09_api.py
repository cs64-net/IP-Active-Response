"""Property 9: API permission enforcement (Requirements 6.2-6.7, 7.2).

Each example creates a key with any permissions and Lifetime, moves a controlled
clock to any time around its expiry and sends every external API endpoint with a
request that would act if it were allowed. Only the feed download and the DNS
lookup are replaced, so that no network is used.
"""
import os
import sqlite3
from datetime import timedelta

from hypothesis import example, given, settings
from hypothesis import strategies as st

import pytest

from clock_fake import FakeClock
from conftest import sign_in_session
from database import get_db
from services import access_audit, access_policy
from services.dns_block_manager import DNSBlockManager
from services.feed_parser import FeedParser

TABLES = ("api_keys", "feeds", "dns_block_entries", "honeypot_instances", "block_entries")
SEEDED = "192.0.2.5"

# endpoint -> (method, address, body, status when allowed, table it writes)
REQUESTS = {
    "external_api.block_ip": (
        "POST", "/api/v1/block", {"ip": "192.0.2.1"}, 200, "block_entries"),
    "external_api.block_bulk": (
        "POST", "/api/v1/block/bulk", {"ips": ["192.0.2.2", "192.0.2.3"]}, 200, "block_entries"),
    "external_api.unblock_ip": (
        "POST", "/api/v1/unblock", {"ip": SEEDED}, 200, "block_entries"),
    "external_api.get_blocklist": ("GET", "/api/v1/blocklist", None, 200, None),
    "external_api.get_lists": ("GET", "/api/v1/lists", None, 200, None),
    "external_api.get_operation": ("GET", "/api/v1/operations/unknown", None, 404, None),
    "external_api.create_feed": (
        "POST", "/api/v1/feeds",
        {"name": "intel", "url": "https://feed.invalid/list.txt", "enabled": False},
        200, "feeds"),
    "external_api.create_dns_block": (
        "POST", "/api/v1/dns-blocks",
        {"domain": "bad.example.com", "dns_server": "192.0.2.53", "enabled": False},
        200, "dns_block_entries"),
    "honeypot.api_instances": ("GET", "/api/v1/honeypot/instances", None, 200, None),
    "honeypot.api_alerts": ("GET", "/api/v1/honeypot/alerts", None, 200, None),
    "honeypot.api_blocked": ("GET", "/api/v1/honeypot/blocked", None, 200, None),
    "honeypot.api_stats": ("GET", "/api/v1/honeypot/stats", None, 200, None),
    "honeypot.api_register_instance": (
        "POST", "/api/v1/honeypot/instances",
        {"name": "hp", "ip_address": "192.0.2.30", "services": {"ssh": 2222}},
        200, "honeypot_instances"),
}


def clear_tables():
    with get_db() as conn:
        for table in TABLES:
            conn.execute(f"DELETE FROM {table}")


def rows(table):
    with get_db() as conn:
        return [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY id")]


@settings(max_examples=100, deadline=None)
@given(
    held=st.sets(st.sampled_from(list(access_policy.PERMISSIONS)), min_size=1),
    days=st.integers(1, 365),
    # Seconds from the expiry; None is the moment of creation
    from_expiry=st.one_of(st.none(), st.sampled_from([-1, 0, 1]),
                          st.integers(-86400, 400 * 86400)),
    order=st.permutations(sorted(REQUESTS)),
)
# The last second of a key that holds everything, and its first expired one
@example(set(access_policy.PERMISSIONS), 1, -1, sorted(REQUESTS))
@example(set(access_policy.PERMISSIONS), 365, 0, sorted(REQUESTS))
def test_property_9_api_permission_enforcement(app, held, days, from_expiry, order):
    """**Validates: Requirements 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 7.2**"""
    assert set(REQUESTS) == set(access_policy.API_PERMISSION)
    clear_tables()
    watcher = sqlite3.connect(os.environ["DATABASE_PATH"])

    def data_version():
        """Changes whenever another connection commits a write."""
        return watcher.execute("PRAGMA data_version").fetchone()[0]

    try:
        with pytest.MonkeyPatch.context() as monkeypatch:
            clock = FakeClock().install(monkeypatch)
            monkeypatch.setattr(FeedParser, "fetch_and_parse",
                                lambda self, url: self.parse_content("192.0.2.10\n"))
            monkeypatch.setattr(DNSBlockManager, "_execute_dig",
                                lambda *a, **k: "192.0.2.20\n")
            admin = app.test_client()
            with admin.session_transaction() as sess:
                sign_in_session(sess)
                sess["_csrf"] = "t"
            created = admin.post("/api/v1/keys", headers={"X-CSRF-Token": "t"}, json={
                "name": "p9", "permissions": sorted(held), "lifetime_days": days})
            assert created.status_code == 200, created.get_data(as_text=True)
            key = created.get_json()["key"]
            with get_db() as conn:
                conn.execute("INSERT INTO block_entries (ip_address, added_by) VALUES (?, 'p9')",
                             (SEEDED + "/32",))

            lasts = timedelta(days=days).total_seconds()
            age = 0 if from_expiry is None else max(0, lasts + from_expiry)
            clock.advance(age)
            expired = age >= lasts

            client = app.test_client()  # no session cookie and no CSRF token
            # A refusal writes an audit entry (Requirement 11.3). It is captured, so
            # that "no data changes" below covers everything else.
            refusals = []
            monkeypatch.setattr(access_audit, "failure",
                                lambda *args, **details: refusals.append(details))
            for endpoint in order:
                method, url, body, allowed_status, table = REQUESTS[endpoint]
                needed = access_policy.API_PERMISSION[endpoint]
                refusals.clear()
                version = data_version()
                written = rows(table) if table else None
                response = client.open(url, method=method, json=body,
                                       headers={"X-API-Key": key})
                sent = (endpoint, response.status_code, response.get_data(as_text=True))
                if expired:
                    assert response.status_code == 401, sent
                    assert data_version() == version, sent
                    assert [r["reason"] for r in refusals] == ["expired"], sent
                elif needed not in held:
                    assert response.status_code == 403, sent
                    assert (response.get_json()["required_permission"]
                            == access_policy.PERMISSIONS[needed]), sent
                    assert data_version() == version, sent
                    assert [r["required"] for r in refusals] == [
                        access_policy.PERMISSIONS[needed]], sent
                else:
                    assert response.status_code == allowed_status, sent
                    if table:
                        assert rows(table) != written, sent
    finally:
        watcher.close()
        clear_tables()
