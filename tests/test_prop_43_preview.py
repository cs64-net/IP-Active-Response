"""Property 43: Preview has no side effects.

**Validates: Requirements 23.2, 23.3**

A preview of generated source content, or of a fetch that fails, must return
the unique valid count or the reason, and leave every table, scheduled job and
device as it was. Only the network boundary (HTTP fetch and ``dig``) is faked.
"""

import ipaddress
import subprocess

import requests
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from conftest import app_password_hash
from database import get_db
from engine_fakes import FakeFleet, add_device
from engine_model import temp_db
from routes import dns_block_routes, feed_routes
from security import password_fingerprint
from services import feed_parser
from services.dns_block_manager import DNSBlockManager

# (text in the source, canonical entry it stands for)
ENTRIES = [
    ("10.1.0.1", "10.1.0.1/32"), ("10.1.0.1/32", "10.1.0.1/32"),
    ("10.1.0.2", "10.1.0.2/32"), ("192.0.2.77/24", "192.0.2.0/24"),
    ("192.0.2.0/24", "192.0.2.0/24"), ("198.51.100.9", "198.51.100.9/32"),
    ("2001:db8::1", "2001:db8::1/128"),
    ("2001:0DB8:0000::0001", "2001:db8::1/128"),
    ("2001:db8:5::/48", "2001:db8:5::/48"),
]
JUNK = ["", "   ", "# 10.9.9.9", "; 10.9.9.8", "bogus", "999.1.1.1",
        "10.0.0.1/33", "0.0.0.0/0", "fe80::1%eth0"]
lines = st.lists(
    st.one_of(
        st.sampled_from(ENTRIES),
        st.sampled_from(ENTRIES).map(lambda e: (f"  {e[0]}  # note", e[1])),
        st.sampled_from(JUNK).map(lambda text: (text, None))),
    max_size=12)

# What a fetch does, and a piece of the reason the user must be shown
FAILURES = {
    "404": "404", "500": "500", "timeout": "timed out",
    "connection": "Connection error", "refused": "Refused to fetch",
    "empty": "Empty response",
}
source = st.one_of(lines, st.sampled_from(sorted(FAILURES)))


def expected_of(content):
    """``(unique entries, reason)`` of one fetch."""
    if isinstance(content, str):
        return set(), FAILURES[content]
    if not "\n".join(text for text, _ in content).strip():
        return set(), "Empty response"
    found = {entry for _, entry in content if entry}
    return found, None if found else "zero valid IPs"


def serve(content):
    if content == "timeout":
        raise requests.exceptions.Timeout()
    if content == "connection":
        raise requests.exceptions.ConnectionError("no route")
    if content == "refused":
        raise ValueError("URL resolves to a disallowed address")
    response = requests.Response()
    response.status_code = int(content) if content in ("404", "500") else 200
    body = "" if isinstance(content, str) else "\n".join(t for t, _ in content)
    response._content = body.encode()
    return response


def seed(db):
    """Give every table a preview could touch something to lose."""
    with get_db(db) as conn:
        conn.execute("INSERT INTO block_entries (ip_address, added_by) "
                     "VALUES ('10.1.0.1/32', 'x')")
        feed = conn.execute(
            "INSERT INTO feeds (name, url, refresh_interval) "
            "VALUES ('f', 'http://old.invalid/a', 3600)").lastrowid
        conn.execute("INSERT INTO feed_entries (feed_id, ip_address) "
                     "VALUES (?, '10.1.0.1/32')", (feed,))
        entry = conn.execute(
            "INSERT INTO dns_block_entries (domain, dns_server, refresh_interval) "
            "VALUES ('old.example.com', '192.0.2.53', 3600)").lastrowid
        conn.execute("INSERT INTO dns_resolved_ips (dns_block_entry_id, ip_address) "
                     "VALUES (?, '10.1.0.1/32')", (entry,))
    return feed, entry


def snapshot(db):
    with get_db(db) as conn:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        rows = {t: [tuple(r) for r in conn.execute(f"SELECT * FROM {t}")]
                for t in tables}
    jobs = []
    for scheduler in (feed_routes._feed_scheduler, dns_block_routes._dns_block_scheduler):
        if scheduler is not None:
            jobs.append(sorted((j.id, str(j.trigger)) for j in scheduler.scheduler.get_jobs()))
    return rows, jobs


def web(app):
    client = app.test_client()
    with client.session_transaction() as session:
        session["user"], session["_csrf"] = "analyst", "token"
        session["pwf"] = password_fingerprint(app_password_hash())
    client.environ_base["HTTP_X_CSRF_TOKEN"] = "token"
    return client


def check(app, request, patches):
    """Run one preview on a seeded database; nothing may change."""
    with temp_db() as (db, monkeypatch):
        fleet = FakeFleet().install(monkeypatch)
        device = add_device(db)
        ids = seed(db)
        patches(monkeypatch)
        client = web(app)
        before = snapshot(db)
        response = request(client, *ids)
        assert snapshot(db) == before
        assert fleet.device(device).calls == []
        return response.status_code, response.get_json()


def assert_answer(answer, count, reason):
    status, body = answer
    if reason is None:
        assert (status, body["success"], body["count"]) == (200, True, count), body
    else:
        assert (status, body["success"]) == (400, False), body
        assert reason in body["message"]


common = dict(max_examples=100, deadline=None,
              suppress_health_check=[HealthCheck.too_slow])


# Feature: engine-scale-review, Property 43: Preview has no side effects
@settings(**common)
@given(content=source, edit=st.booleans())
def test_prop_43_feed_preview(app, content, edit):
    """**Validates: Requirements 23.2, 23.3**"""
    def request(client, feed, entry):
        data = {"url": "http://feeds.invalid/list.txt"}
        if edit:
            data["id"] = str(feed)
        return client.post("/feeds/preview", data=data)

    answer = check(app, request, lambda patch: patch.setattr(
        feed_parser, "safe_get", lambda url, **kwargs: serve(content)))
    found, reason = expected_of(content)
    assert_answer(answer, len(found), reason)


# Feature: engine-scale-review, Property 43: Preview has no side effects
@settings(**common)
@given(v4=source, v6=source,
       versions=st.sampled_from((["ipv4"], ["ipv6"], ["ipv4", "ipv6"])))
def test_prop_43_geo_preview(app, v4, v6, versions):
    """**Validates: Requirements 23.2, 23.3**"""
    def fetch(url, **kwargs):
        return serve(v6 if "ipv6" in url else v4)

    answer = check(
        app,
        lambda client, feed, entry: client.post(
            "/geo-blocks/preview",
            json={"country_code": "cn", "ip_versions": versions}),
        lambda patch: patch.setattr(feed_parser, "safe_get", fetch))

    results = [expected_of({"ipv4": v4, "ipv6": v6}[v]) for v in versions]
    good = [found for found, reason in results if reason is None]
    if good:  # one version is enough; the others are reported
        assert_answer(answer, sum(map(len, good)), None)
        assert len(answer[1]["errors"]) == len(results) - len(good)
    else:
        for _, reason in results:
            assert_answer(answer, 0, reason)


ADDRESSES = [text for text, _ in ENTRIES if "/" not in text]
dig = st.one_of(
    st.sampled_from(("timeout", "exit")),
    st.lists(st.sampled_from(ADDRESSES + ["alias.example.com.", ""]), max_size=6))


# Feature: engine-scale-review, Property 43: Preview has no side effects
@settings(**common)
@given(a=dig, aaaa=dig, edit=st.booleans())
def test_prop_43_dns_preview(app, a, aaaa, edit):
    """**Validates: Requirements 23.2, 23.3**"""
    answers = {"A": a, "AAAA": aaaa}

    def run(self, domain, dns_server, record_type="A"):
        output = answers[record_type]
        if output == "timeout":
            raise subprocess.TimeoutExpired("dig", 10)
        if output == "exit":
            raise subprocess.CalledProcessError(9, "dig")
        return "\n".join(output)

    def request(client, feed, entry):
        data = {"domain": "example.com", "dns_server": "192.0.2.53"}
        if edit:
            data["id"] = str(entry)
        return client.post("/dns-blocks/preview", data=data)

    answer = check(app, request, lambda patch: patch.setattr(
        DNSBlockManager, "_execute_dig", run))

    found = {ipaddress.ip_address(line) for output in (a, aaaa)
             if isinstance(output, list) for line in output if line in ADDRESSES}
    # A failed A lookup with nothing from AAAA, or an entry that loses every
    # address, is a failure with its reason
    if not found and isinstance(a, str):
        assert_answer(answer, 0, "lookup failed")
    elif not found and edit:
        assert_answer(answer, 0, "zero valid IPs")
    else:
        assert_answer(answer, len(found), None)
