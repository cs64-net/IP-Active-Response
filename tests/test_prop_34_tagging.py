"""Property 34: Upgrade tagging.

A database of the previous version is upgraded with ``init_db``. The real
``LinuxClient`` then runs against ``FakeLinux`` through unblocks, blocks,
outages, restarts, decommission cleanup and tagging failures.

**Validates: Requirements 19.8, 19.9**
"""

import ipaddress
import json
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path

import pytest
from hypothesis import HealthCheck, event, example, given, settings
from hypothesis import strategies as st

from clients.linux_client import LinuxClient, TEST_PREFIXES
from clock_fake import FakeClock
from config import Config
from database import get_db, init_db
from engine_fakes import query
from fake_routes import FakeLinux, Route
from services import connectivity, op_queue, route_tagging
from services.queue_processor import QueueProcessor
from services.rules_engine import RulesEngine

SCHEMA = (Path(__file__).parent / "fixtures" / "schema_a5c30ed.sql").read_text(
    encoding="utf-8")
IPS = ("10.1.0.1/32", "10.1.0.2/32", "10.2.0.0/24", "fd00::1/128", "fd00:2::/64")
NEW_IP = "10.9.9.9/32"
DEVICE = 1
REMOVE_STATUSES = ("pending", "in_progress", "failed", "completed", "cancelled")


@st.composite
def histories(draw):
    """What the previous version left behind for each IP, and the routes."""
    ips = {}
    for ip in IPS:
        ips[ip] = (
            draw(st.booleans()),                                    # success record
            draw(st.none() | st.sampled_from(REMOVE_STATUSES)),     # remove row
            # (route without metric, route with metric 100), each a protocol
            (draw(st.sampled_from((None, "boot", "boot", "static"))),
             draw(st.sampled_from((None, None, None, "boot", "static")))),
        )
    return ips


events = st.lists(st.one_of(
    st.tuples(st.just("poll")),
    st.tuples(st.just("unblock"), st.sampled_from(IPS)),
    st.tuples(st.just("block"), st.sampled_from(IPS + (NEW_IP,))),
    st.tuples(st.just("outage")),
    st.tuples(st.just("up")),
    st.tuples(st.just("restart")),
    st.tuples(st.just("cleanup")),
    st.tuples(st.just("fail"), st.sampled_from(("protocol", "read", "drop"))),
    st.tuples(st.just("heal")),
    st.tuples(st.just("advance"), st.sampled_from((31, 3600, 90000))),
), max_size=14)


def old_database(path, history):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO app_settings (id) VALUES (1)")
    conn.execute("INSERT INTO managed_devices (id, hostname, device_type, ssh_username, "
                 "block_method, status) VALUES (?, 'linux.invalid', 'linux', 'root', "
                 "'null_route', 'online')", (DEVICE,))
    for ip, (success, removal, _) in history.items():
        if success:
            entry = conn.execute(
                "INSERT INTO block_entries (ip_address, added_by) VALUES (?, 't')",
                (ip,)).lastrowid
            conn.execute("INSERT INTO push_statuses (block_entry_id, device_id, status) "
                         "VALUES (?, ?, 'success')", (entry, DEVICE))
        if removal:
            conn.execute(
                "INSERT INTO operation_queue (operation_id, device_id, action, "
                "ip_addresses, status) VALUES ('old', ?, 'remove', ?, ?)",
                (DEVICE, json.dumps([ip]), removal))
    conn.commit()
    conn.close()


def table(routes):
    return Counter((str(r.net), r.type, r.proto, r.metric) for r in routes)


# Feature: engine-scale-review, Property 34: Upgrade tagging
@settings(max_examples=100, deadline=None,
          suppress_health_check=[HealthCheck.too_slow])
@given(history=histories(), busybox=st.booleans(), sequence=events)
# Limited `ip`: a static route plus an untagged one with a metric
@example(history={ip: (False, "pending" if ip == IPS[1] else None,
                       ("static", "boot") if ip == IPS[1] else (None, None))
                  for ip in IPS}, busybox=True, sequence=[])
def test_upgrade_tagging(history, busybox, sequence):
    recorded = {ip for ip, (success, removal, _) in history.items()
                if success or removal in ("pending", "in_progress", "failed")}
    routes = [Route(ip, proto=proto, metric=metric)
              for ip, (_, _, protos) in history.items()
              for proto, metric in zip(protos, (None, 100)) if proto]
    # A limited `ip` leaves a destination with more than one route as it is
    count = Counter(str(r.net) for r in routes)
    expected = table(
        Route(str(r.net), proto="201" if str(r.net) in recorded and r.proto == "boot"
              and not (busybox and count[str(r.net)] > 1) else r.proto,
              metric=r.metric) for r in routes)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory, \
            pytest.MonkeyPatch.context() as patch:
        db = str(Path(directory) / "engine.db")
        patch.setattr(Config, "DATABASE_PATH", db)
        old_database(db, history)
        init_db(db)

        def backlog():
            return set(route_tagging.backlog(db, DEVICE))

        assert backlog() == recorded
        clock = FakeClock().install(patch)
        fake = FakeLinux(*routes, busybox=busybox)
        fake.install(patch)
        network = {"up": True, "drop": False}
        tagged = []  # route table right after tagging succeeded
        early = []   # route changes sent before tagging; the engine catches errors

        def connect(client):
            if not network["up"]:
                raise ConnectionRefusedError("connection refused")
            return type("Session", (), {"close": lambda self: None})()

        def run(client, ssh, command):
            changes = any(f"route {verb} " in command for verb in ("add", "del", "replace"))
            self_test = any(p in command for ps in TEST_PREFIXES.values() for p in ps)
            if changes and not self_test:
                if network["drop"]:
                    network["drop"] = False
                    raise ConnectionResetError("connection reset")
                if backlog() and not ("replace blackhole" in command
                                      or "proto boot" in command):
                    early.append(command)
            return fake.run(command)

        real_tag = route_tagging.tag_device

        def tag(db_path, device, factory):
            done = real_tag(db_path, device, factory)
            if done:
                tagged.append(table(fake.routes))
            return done

        patch.setattr(LinuxClient, "_get_ssh_client", connect)
        patch.setattr(LinuxClient, "_run_cmd", run)
        patch.setattr(route_tagging, "tag_device", tag)
        processor = QueueProcessor(db)
        processor.orchestrator.reset_in_progress()  # as start() does

        def device():
            return query(db, "SELECT * FROM managed_devices")

        def poll():
            processor.poll()
            assert processor.orchestrator.wait_idle(10)

        def heal():
            fake.rt_protos, network["drop"] = "", False
            fake.fail.clear()

        def apply(step):
            name = step[0]
            if name == "poll":
                poll()
            elif name == "unblock":
                if query(db, "SELECT 1 FROM block_entries WHERE ip_address = ?", (step[1],)):
                    RulesEngine(db).process_unblock([step[1]], "t")
            elif name == "block":
                with get_db(db) as conn:
                    conn.execute("INSERT OR IGNORE INTO block_entries (ip_address, added_by) "
                                 "VALUES (?, 't')", (step[1],))
                    if device() and not device()[0]["decommissioning"]:
                        op_queue.enqueue(conn, DEVICE, "add", [step[1]], "api", "new")
            elif name == "outage":
                network["up"] = False
            elif name == "up":
                network["up"] = True
                connectivity.record_reached(DEVICE, by_call=False, db_path=db)
            elif name == "restart":
                init_db(db)
                processor.orchestrator.reset_in_progress()
            elif name == "cleanup":
                if device():
                    RulesEngine(db).decommission_device(DEVICE, cleanup=True)
            elif name == "fail":
                if step[1] == "protocol":
                    fake.rt_protos = "201 other\n"
                elif step[1] == "read":
                    fake.fail["ip route show table main"] = (2, "", "boom")
                else:
                    network["drop"] = True
            elif name == "heal":
                heal()
            else:
                clock.advance(step[1])

        for step in sequence:
            apply(step)

        heal()
        for _ in range(4):
            apply(("up",))
            apply(("advance", 90000))
            apply(("poll",))

        assert early == [], "route change before tagging"
        assert backlog() == set()
        if recorded:
            assert tagged and tagged[0] == expected
            event("tagged after events" if sequence else "tagged at once")
