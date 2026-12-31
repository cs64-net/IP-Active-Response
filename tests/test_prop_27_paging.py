"""Property 27: Paging.

Every List_View is filled with generated rows. The expected rows of a search,
filter and sort are worked out from the generated data or from the unfiltered
list, without the server's query code.
"""
import json
import shutil
import tempfile
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlencode

import pytest
from hypothesis import HealthCheck, example, given, settings, strategies as st

from conftest import login
from database import get_db
from engine_fakes import add_device, make_db

PRECEDENCE = ("in_progress", "pending", "failed", "completed", "cancelled")
# Includes the characters that are special in a LIKE pattern
TEXT = st.text(alphabet="aAb1_%\\.", min_size=1, max_size=3)


def stamp(n):
    return f"2030-01-0{n + 1} 00:00:00"


def insert(conn, table, **values):
    return conn.execute(
        f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",
        tuple(values.values())).lastrowid


def device(conn, r, i, **extra):
    return insert(conn, "managed_devices", hostname=f"h{i}{r['a']}.invalid",
                  friendly_name=r["b"] if r["k"] % 2 else "", device_type="linux",
                  ssh_port=22, ssh_username="u", ssh_password="p", **extra)


def seed_blocklist(conn, records):
    devices = [device(conn, {"a": "x", "b": "y", "k": 0}, i) for i in range(2)]
    for i, r in enumerate(records):
        entry = insert(conn, "block_entries", ip_address=f"10.0.{i}.1/32", added_by=r["a"],
                       added_at=stamp(r["n"]), note=r["b"])
        if r["k"] < 4:
            insert(conn, "push_statuses", block_entry_id=entry, device_id=devices[r["n"] % 2],
                   status=("pending", "in_progress", "failed", "success")[r["k"]])


def seed_audit(conn, records):
    for i, r in enumerate(records):
        insert(conn, "audit_log", timestamp=stamp(r["n"]), event_type=("block", "push")[r["k"] % 2],
               user=r["a"], action=r["b"], details=f"d{r['a']}",
               device_id=device(conn, r, i) if r["k"] < 3 else None)


def seed_feeds(conn, records):
    for i, r in enumerate(records):
        insert(conn, "feeds", name=("Geo: " if r["k"] == 5 else "") + f"{r['a']}{i}",
               url=f"https://{r['b']}.invalid/{i}", refresh_interval=60 + r["n"],
               enabled=r["k"] % 2, last_fetch_status=("success", "failed", "pending")[r["k"] % 3],
               last_fetch_time=stamp(r["n"]), last_fetch_ip_count=r["n"], created_at=stamp(r["k"]))


def seed_dns(conn, records):
    for i, r in enumerate(records):
        insert(conn, "dns_block_entries", domain=f"{r['a']}{i}.test", dns_server=r["b"],
               refresh_interval=60 + r["n"], enabled=r["k"] % 2,
               last_refresh_status=("success", "error", "pending")[r["k"] % 3],
               last_refresh_time=stamp(r["n"]), last_refresh_ip_count=r["n"],
               created_at=stamp(r["k"]))


def instance(conn, r, i):
    return insert(conn, "honeypot_instances", name=f"{r['a']}{i}", ip_address=f"192.0.2.{i}",
                  token_hash=f"h{i}", token_prefix="p")


def seed_alerts(conn, records):
    for i, r in enumerate(records):
        insert(conn, "honeypot_alerts", attacker_ip=f"10.0.{r['n']}.1/32", service_name=r["b"],
               instance_id=instance(conn, r, i), alert_timestamp=stamp(r["n"]),
               received_at=stamp(r["n"]),
               status=("blocked", "updated", "skipped_invalid")[r["k"] % 3])


def seed_blocked(conn, records):
    for i, r in enumerate(records):
        ip = f"10.0.{r['k']}.1/32"
        insert(conn, "honeypot_block_entries", ip_address=ip, instance_id=instance(conn, r, i),
               service_name=r["b"], blocked_at=stamp(r["n"]))
        for _ in range(r["n"]):
            insert(conn, "honeypot_alerts", attacker_ip=ip, service_name="ssh",
                   instance_id=1, alert_timestamp=stamp(r["k"]), received_at=stamp(r["k"]))


def seed_devices(conn, records):
    for i, r in enumerate(records):
        device(conn, r, i, status=("online", "offline", "unknown")[r["n"] % 3])


def seed_operations(conn, records):
    for i, r in enumerate(records):
        insert(conn, "operation_queue", operation_id=f"op{r['k']}", device_id=device(conn, r, i),
               action=("add", "remove")[r["n"] % 2], ip_addresses=json.dumps([f"10.0.{i}.1/32"]),
               status=("pending", "in_progress", "completed", "cancelled")[r["n"]],
               created_at=stamp(r["n"]), error_message=r["b"], ip_count=1)


def seed_rows(conn, records):
    for i, r in enumerate(records):
        insert(conn, "operation_queue", operation_id="op", device_id=device(conn, r, i),
               action="add", ip_addresses=json.dumps([f"10.0.{i}.1/32"]), status="pending",
               created_at=stamp(r["n"]), ip_count=1)


def seed_items(conn, records):
    """One IP on one device per record, both as a push status and in one operation."""
    for i, r in enumerate(records):
        ip = f"10.0.{i}.1/32"
        device_id = device(conn, r, i)
        entry = insert(conn, "block_entries", ip_address=ip, added_by="a")
        status = ("success", "pending", "failed")[r["k"] % 3]
        insert(conn, "push_statuses", block_entry_id=entry, device_id=device_id, status=status,
               error_message=r["a"] if status == "failed" else None)
        queued = {"success": "completed"}.get(status, status)
        insert(conn, "operation_queue", operation_id="op", device_id=device_id, action="add",
               ip_addresses=json.dumps([ip]), status=queued, ip_count=1,
               ip_errors=json.dumps({ip: r["a"]}) if status == "failed" else None)
        if status == "failed":
            insert(conn, "failed_items", device_id=device_id, ip=ip, action="add",
                   kind="rejected", message=r["a"], operation_id="op")


class View(NamedTuple):
    seed: object
    url: str
    key: object                 # item -> what identifies it
    sorts: dict = {}            # sort name -> value of an item
    search: object = None       # item -> searched texts
    filters: dict = {}          # name -> (value of an item, allowed values)


def field(name):
    return lambda item: item[name]


def fields(*names):
    return lambda item: [item[n] for n in names]


ITEM_SORTS = {"device": field("device"), "ip": field("ip")}
CATEGORY_FILTER = {"category": (field("category"), ("succeeded", "failed", "pending"))}

VIEWS = {
    "blocklist": View(
        seed_blocklist, "/api/dashboard", field("ip_address"),
        {"ip": field("ip_address"), "added_by": field("added_by"),
         "added_at": field("added_at"), "note": field("note")},
        fields("ip_address", "added_by", "added_at", "note"),
        {"status": (lambda e: [b["status"] for b in e["push_status"]["badges"]],
                    ("pending", "in_progress", "failed"))}),
    "audit": View(
        seed_audit, "/api/audit", field("id"),
        {"time": field("time"), "event_type": field("event_type"), "user": field("user"),
         "action": field("action"), "device": field("device")},
        fields("event_type", "user", "action", "device", "target_ips", "details"),
        {"event_type": (field("event_type"), ("block", "push"))}),
    "feeds": View(
        seed_feeds, "/api/feeds", field("id"),
        {"name": field("name"), "url": field("url"), "interval": field("refresh_interval"),
         "enabled": field("enabled"), "last_fetch": field("last_fetch_time"),
         "status": field("last_fetch_status"), "ip_count": field("last_fetch_ip_count"),
         "created": field("created_at")},
        fields("name", "url"),
        {"status": (field("last_fetch_status"), ("success", "failed", "pending")),
         "enabled": (lambda f: str(f["enabled"]), ("0", "1"))}),
    "dns": View(
        seed_dns, "/api/dns-blocks", field("id"),
        {"domain": field("domain"), "server": field("dns_server"),
         "interval": field("refresh_interval"), "enabled": field("enabled"),
         "last_refresh": field("last_refresh_time"), "status": field("last_refresh_status"),
         "ip_count": field("last_refresh_ip_count"), "created": field("created_at")},
        fields("domain", "dns_server"),
        {"status": (field("last_refresh_status"), ("success", "error", "pending")),
         "enabled": (lambda e: str(e["enabled"]), ("0", "1"))}),
    "honeypot_alerts": View(
        seed_alerts, "/api/dashboard/honeypot-alerts", field("id"),
        {"time": field("received_at"), "ip": field("attacker_ip"),
         "service": field("service_name"), "instance": field("instance_name"),
         "status": field("status")},
        fields("attacker_ip", "service_name", "instance_name"),
        {"status": (field("status"), ("blocked", "updated", "skipped_invalid"))}),
    "honeypot_blocked": View(
        seed_blocked, "/api/dashboard/honeypot", field("ip_address"),
        {"last_seen": field("last_seen"), "ip": field("ip_address"), "hits": field("hits")},
        lambda i: [i["ip_address"], *i["honeypots"], *i["services"]]),
    "devices": View(
        seed_devices, "/api/devices/status", field("id"),
        {"name": field("name"), "state": field("state")},
        fields("name", "hostname"),
        {"state": (field("state"), ("online", "offline", "unknown"))}),
    "operations": View(
        seed_operations, "/api/operations", field("operation_id"),
        # Highest status first, then newest first
        {"priority": lambda o: (PRECEDENCE.index(o["status"]), -int(o["created_at"][8:10])),
         "created": field("created_at")},
        None,  # searched in the queue rows, see expected_operations
        {"status": (field("status"), PRECEDENCE)}),
    "operation_rows": View(seed_rows, "/api/operations/op/rows", field("id")),
    "blocklist_items": View(
        seed_items, "/api/push-status/items", field("ip"), ITEM_SORTS,
        fields("device", "ip", "error_message"), CATEGORY_FILTER),
    "operation_items": View(
        seed_items, "/api/push-status/items?operation_id=op", field("ip"), ITEM_SORTS,
        fields("device", "ip", "error_message"), CATEGORY_FILTER),
}


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    with pytest.MonkeyPatch.context() as monkeypatch:
        return make_db(tmp_path_factory.mktemp("template"), monkeypatch)


@pytest.fixture(scope="module")
def browser_session(app):
    client = app.test_client()
    login(client)
    return client


def matching_operations(db, needle):
    """Operations with a queue row whose searched columns contain *needle*."""
    with get_db(db) as conn:
        rows = conn.execute(
            """SELECT q.operation_id, q.id, q.action, q.ip_addresses, q.status, q.created_at,
                      q.error_message, md.hostname, md.friendly_name
               FROM operation_queue q JOIN managed_devices md ON md.id = q.device_id""").fetchall()
    return {row[0] for row in rows
            if any(needle in str(value or "").lower() for value in row)}


@st.composite
def cases(draw, name):
    view = VIEWS[name]
    records = draw(st.lists(st.fixed_dictionaries(
        {"a": TEXT, "b": TEXT, "n": st.integers(0, 3), "k": st.integers(0, 5)}), max_size=10))
    query = {}
    if view.search or name == "operations":
        query["search"] = draw(st.just("") | TEXT)
    if view.sorts:
        query["sort"] = draw(st.sampled_from(["", "-"])) + draw(st.sampled_from(sorted(view.sorts)))
    for key, (_, allowed) in view.filters.items():
        query[key] = draw(st.sampled_from(["", "", *allowed]))
    invalid = [("page", v) for v in ("0", "-1", "x", "1.5", "")]
    invalid += [("page_size", v) for v in ("0", "501", "x", "")]
    if view.sorts:
        invalid += [("sort", "nope"), ("sort", "--")]
    invalid += [(key, "nope") for key in view.filters if name != "audit"]  # any event type
    return {"records": records, "query": query, "size": draw(st.integers(1, 4)),
            "invalid": draw(st.sampled_from(invalid))}


def check(template, client, name, case):
    view = VIEWS[name]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, \
            pytest.MonkeyPatch.context() as monkeypatch:
        db = str(Path(tmp) / "engine.db")
        shutil.copy(template, db)
        monkeypatch.setattr("config.Config.DATABASE_PATH", db)
        with get_db(db) as conn:
            view.seed(conn, case["records"])

        def get(**query):
            separator = "&" if "?" in view.url else "?"
            return client.get(view.url + separator + urlencode(query))

        def body(**query):
            response = get(**query)
            assert response.status_code == 200, (query, response.data)
            return response.get_json()

        query = {k: v for k, v in case["query"].items() if v}
        everything = body(page=1, page_size=500)["items"]
        assert len({view.key(i) for i in everything}) == len(everything)

        # The filtered and sorted whole, without the server's help
        expected = everything
        needle = query.get("search", "").lower()
        if needle and name == "operations":
            found = matching_operations(db, needle)
            expected = [i for i in expected if view.key(i) in found]
        elif needle:
            expected = [i for i in expected
                        if any(needle in str(v or "").lower() for v in view.search(i))]
        for key, (value, _) in view.filters.items():
            if key in query:
                expected = [i for i in expected if query[key] == value(i)
                            or (isinstance(value(i), list) and query[key] in value(i))]

        whole = body(page=1, page_size=500, **query)
        assert whole["total"] == len(expected)
        assert {view.key(i) for i in whole["items"]} == {view.key(i) for i in expected}
        if "sort" in query:
            value = view.sorts[query["sort"].removeprefix("-")]
            ordered = [(value(i) is not None, value(i)) for i in whole["items"]]
            assert ordered == sorted(ordered, reverse=query["sort"].startswith("-"))

        size, joined = case["size"], []
        pages = max(1, -(-len(expected) // size))
        for number in range(1, pages + 2):
            page = body(page=number, page_size=size, **query)
            assert (page["total"], page["pages"], page["page"]) == (len(expected), pages, number)
            assert len(page["items"]) <= size
            joined += page["items"]
        assert [view.key(i) for i in joined] == [view.key(i) for i in whole["items"]]

        parameter, bad = case["invalid"]
        response = get(**{"page": "1", parameter: bad})
        assert response.status_code == 400, (parameter, bad)
        message = response.get_json()["message"]
        assert parameter in message and bad in message


# Feature: engine-scale-review, Property 27: Paging
@pytest.mark.parametrize("name", sorted(VIEWS))
def test_prop_27_paging(template, browser_session, name):
    """**Validates: Requirements 16.6, 16.15, 24.2, 24.3**"""

    @settings(max_examples=100, deadline=None,
              suppress_health_check=[HealthCheck.too_slow])
    @given(case=cases(name))
    def run(case):
        check(template, browser_session, name, case)

    if name == "operations":  # descending priority reverses both of its parts
        records = [{"a": "a", "b": "b", "n": n, "k": n} for n in (0, 2)]
        run = example(case={"records": records, "query": {"sort": "-priority"}, "size": 1,
                            "invalid": ("page", "0")})(run)
    run()
